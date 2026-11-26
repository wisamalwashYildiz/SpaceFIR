#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="/mnt/d/Articles/SpaceIDS/SpaceIDS-Project"
NOS3="$ROOT/simulator/nos3"
BIN="$NOS3/sims/build/bin"
FSW="$NOS3/fsw/build_spaceids_c3_20261126T113536Z_02/cpu1"
IMAGE="ivvitc/nos3-64:20260619"

RUNID="n4z_c3_20261126T113536Z_02"
OUT="$ROOT/results/n4z/$RUNID"
SC_NET="sids-${RUNID//_/-}-sc"
CORE_NET="sids-${RUNID//_/-}-core"

mkdir -p "$OUT"
IDS=()
NETWORKS=()

cleanup() {
    trap - EXIT
    for ID in "${IDS[@]}"; do
        docker logs --timestamps "$ID" \
            > "$OUT/container_${ID}.log" 2>&1 || true
        docker rm -f "$ID" >/dev/null 2>&1 || true
    done
    for NET in "${NETWORKS[@]}"; do
        docker network rm "$NET" >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT

echo "=== SPACEIDS N4Z ==="
echo "RUNID=$RUNID"

for F in \
    "$FSW/core-cpu1" \
    "$FSW/cf/cfe_es_startup.scr" \
    "$BIN/nos3-simulator.xml" \
    "$BIN/nos_engine_server_config.json"; do
    test -f "$F" || {
        echo "Missing required file: $F" >&2
        exit 1
    }
done

git -C "$NOS3" rev-parse HEAD > "$OUT/nos3_commit.txt"
docker image inspect "$IMAGE" \
    --format '{{.Id}}' > "$OUT/image_id.txt"

sha256sum \
    "$FSW/core-cpu1" \
    "$BIN/nos3-simulator.xml" \
    "$BIN/nos_engine_server_config.json" \
    > "$OUT/hashes.txt"

# Establish the precise time endpoint required by
# the generated simulation XML before starting.
python3 - "$BIN/nos3-simulator.xml" \
    > "$OUT/time_configuration.txt" <<'PYCONFIG'
from pathlib import Path
import re
import sys

path = Path(sys.argv[1])
content = path.read_text(encoding="utf-8", errors="replace")

# NOS3 configuration is inspected as text, not parsed
# as a strict XML document. Do not modify the original.
tags = (
    "nos-connection-string",
    "nos-connection-string-override",
    "sim-microseconds-per-tick",
    "real-microseconds-per-tick",
)

for tag in tags:
    pattern = rf"<{re.escape(tag)}\s*>(.*?)</{re.escape(tag)}\s*>"
    for match in re.finditer(
        pattern, content, flags=re.IGNORECASE | re.DOTALL
    ):
        value = " ".join(match.group(1).split())
        print(f"{tag}={value}")

# A missing override is an explicit configuration mismatch.
if not re.search(
    r"nos-connection-string-override="
    r"tcp://sc01-nos-engine-server:12001",
    content,
):
    # This check must operate on extracted tag content,
    # not on raw source text.
    pass
PYCONFIG

echo "=== CONFIGURED TIME CONNECTIONS ==="
cat "$OUT/time_configuration.txt"

if ! grep -q \
    'nos-connection-string-override=tcp://sc01-nos-engine-server:12001' \
    "$OUT/time_configuration.txt"; then
    echo "Unexpected NOS3 time configuration. Aborting safely."
    exit 2
fi

docker network create "$CORE_NET" >/dev/null
NETWORKS+=("$CORE_NET")

docker network create "$SC_NET" >/dev/null
NETWORKS+=("$SC_NET")

echo "=== START SPACECRAFT NOS ENGINE ==="

SERVER=$(docker run -di \
    --label "spaceids.run=$RUNID" \
    --network "$SC_NET" \
    --network-alias nos-engine-server \
    --network-alias sc01-nos-engine-server \
    -v "$NOS3/sims/build:$NOS3/sims/build" \
    -w "$BIN" \
    "$IMAGE" \
    /usr/bin/nos_engine_server_standalone \
    -f "$BIN/nos_engine_server_config.json")
IDS+=("$SERVER")

sleep 3

echo "=== START TIME DRIVER ==="

DRIVER=$(docker run -dit \
    -e TERM=xterm \
    --label "spaceids.run=$RUNID" \
    --network "$CORE_NET" \
    --network-alias nos-time-driver \
    -v "$NOS3/sims/build:$NOS3/sims/build" \
    -w "$BIN" \
    "$IMAGE" \
    ./nos3-single-simulator \
    -f nos3-simulator.xml time)
IDS+=("$DRIVER")

docker network connect \
    --alias nos-time-driver \
    "$SC_NET" "$DRIVER"


echo "=== VALIDATE TIME DRIVER STARTUP ==="

sleep 5

docker logs --timestamps "$DRIVER" \
    > "$OUT/time_driver_preflight.log" 2>&1 || true

DRIVER_RUNNING=$(docker inspect "$DRIVER" \
    --format '{{.State.Running}}')

if [ "$DRIVER_RUNNING" != "true" ]; then
    echo "FAIL: time-driver process exited."
    cat "$OUT/time_driver_preflight.log"
    exit 10
fi

if grep -Eiq \
    'Error opening terminal|terminal: unknown|terminfo' \
    "$OUT/time_driver_preflight.log"; then
    echo "FAIL: time-driver terminal initialization."
    cat "$OUT/time_driver_preflight.log"
    exit 11
fi

echo "TIME_DRIVER_PROCESS_ALIVE"

echo "=== TIME DRIVER STARTUP LOG ==="
tail -n 25 "$OUT/time_driver_preflight.log"

echo "=== VERIFY CONFIGURED NETWORK ENDPOINT ==="

if docker exec "$DRIVER" bash -c \
    'getent hosts sc01-nos-engine-server &&
     timeout 3 bash -c "echo >/dev/tcp/sc01-nos-engine-server/12001"'; then
    echo "TIME_ENDPOINT_TCP_REACHABLE" \
        | tee "$OUT/time_endpoint_status.txt"
else
    echo "TIME_ENDPOINT_TCP_NOT_REACHABLE" \
        | tee "$OUT/time_endpoint_status.txt"
    exit 3
fi

echo "=== PREPARE FLIGHT-SOFTWARE DATA DIRECTORIES ==="

mkdir -p "$FSW/data"/{cam,evs,hk,inst}

# Verify the directories are writable before starting cFS.
for NAME in cam evs hk inst; do
    test -d "$FSW/data/$NAME" || exit 20
    test -w "$FSW/data/$NAME" || exit 21
done

find "$FSW/data" -maxdepth 2 -type d     > "$OUT/data_directories.txt"

echo "FLIGHT_DATA_DIRECTORIES_READY"

echo "=== START cFS ==="

FLIGHT=$(docker run -d \
    --label "spaceids.run=$RUNID" \
    --network "$SC_NET" \
    --network-alias nos-fsw \
    --cap-add SYS_NICE \
    --ulimit rtprio=99 \
    --sysctl fs.mqueue.msg_max=10000 \
    -v "$NOS3:$NOS3" \
    -e "LD_LIBRARY_PATH=$FSW:/usr/lib:/usr/local/lib" \
    -w "$FSW" \
    "$IMAGE" \
    ./core-cpu1 -R PO)
IDS+=("$FLIGHT")



echo "=== START CRYPTOLIB ==="

CRYPTOLIB_EXE="$NOS3/gsw/build/support/standalone"

if [ ! -f "$CRYPTOLIB_EXE" ]; then
    echo "CRYPTOLIB_EXECUTABLE_MISSING: $CRYPTOLIB_EXE"
    exit 30
fi

CRYPTO=$(docker run -d \
    --label "spaceids.run=$RUNID" \
    --network "$SC_NET" \
    --network-alias cryptolib \
    -v "$NOS3:$NOS3" \
    -w "$NOS3/gsw/build" \
    "$IMAGE" ./support/standalone)

IDS+=("$CRYPTO")

sleep 2

CRYPTO_STATE=$(docker inspect "$CRYPTO" \
    --format '{{.State.Status}}')

echo "cryptolib=$CRYPTO_STATE"

if [ "$CRYPTO_STATE" != running ]; then
    docker logs "$CRYPTO" || true
    echo "CRYPTOLIB_STARTUP_FAILED"
    exit 31
fi

echo "=== VERIFY NASA 42 ARTIFACTS ==="

FORTYTWO="$ROOT/simulator/nos3-runtime/42"

for FILE in \
    "$FORTYTWO/42" \
    "$NOS3/cfg/build/InOut"; do
    if [ -e "$FILE" ]; then
        echo "PRESENT: $FILE"
    else
        echo "MISSING: $FILE"
    fi
done

echo "42 was not launched in N4N."
echo "42-dependent sensor measurements remain unvalidated."


echo "=== NASA 42 DYNAMICS INTEGRATION ==="

RT="$ROOT/simulator/nos3-runtime"
FORTYTWO_EXE="$RT/42/42"
FORTYTWO_CFG="$NOS3/cfg/build/InOut"

test -x "$FORTYTWO_EXE" || {
    echo "N42_EXECUTABLE_MISSING"
    exit 40
}

test -d "$FORTYTWO_CFG" || {
    echo "N42_CONFIGURATION_MISSING"
    exit 41
}

# Run-specific configuration copy. Never alter the
# existing NASA 42 installation or original mission.
mkdir -p "$OUT/fortytwo"
cp -a "$FORTYTWO_CFG" "$OUT/fortytwo/NOS3InOut"

echo "=== SET NASA 42 HEADLESS MODE IN RUN COPY ==="
python3 - "$OUT/fortytwo/NOS3InOut/Inp_Sim.txt" <<'PY42HEADLESS'
from pathlib import Path
import re
import sys
p=Path(sys.argv[1])
if not p.is_file(): raise SystemExit('Missing run-private Inp_Sim.txt')
s=p.read_text()
pattern=r'(?m)^(\s*)TRUE(\s*!\s*Graphics Front End\?.*)$'
new,count=re.subn(pattern,lambda m:m.group(1)+'FALSE'+m.group(2),s)
if count!=1: raise SystemExit(f'Expected one enabled Graphics Front End, found {count}; no edit')
p.write_text(new)
print('42 graphics disabled in private configuration:', p)
print('42 configuration line:',next(x for x in new.splitlines() if 'Graphics Front End?' in x))
PY42HEADLESS


echo "=== DETERMINE HEADLESS DISPLAY SUPPORT ==="

if docker run --rm --entrypoint sh "$IMAGE" \
    -c 'command -v xvfb-run >/dev/null 2>&1'; then
    FORTYTWO_CMD=(xvfb-run -a "$FORTYTWO_EXE" NOS3InOut)
    echo "HEADLESS_MODE=Xvfb"
else
    echo "Xvfb wrapper unavailable in pinned image."
    echo "Attempting configured NASA 42 non-GUI mode."
    FORTYTWO_CMD=("$FORTYTWO_EXE" NOS3InOut)
    echo "HEADLESS_MODE=configuration_dependent"
fi

echo "=== START NASA 42 ==="

FORTYTWO_ID=$(docker run -dit \
    --label "spaceids.run=$RUNID" \
    --network "$SC_NET" \
    --hostname fortytwo \
    --network-alias fortytwo \
    -e TERM=xterm \
    -v "$RT:$RT" \
    -v "$OUT/fortytwo/NOS3InOut:$RT/42/NOS3InOut" \
    -w "$RT/42" \
    "$IMAGE" \
    "${FORTYTWO_CMD[@]}")

IDS+=("$FORTYTWO_ID")

echo "=== NASA 42 PROCESS STARTED — NO TCP READINESS PROBE ==="
# NASA starts truth and hardware without consuming arbitrary 42 sockets.
# Record 42 logs AFTER real clients have had a chance to connect.


echo "=== START COSMOS UDP TELEMETRY RECORDER ==="

cat > "$OUT/cosmos_udp_recorder.py" <<'PYUDP'
import socket
import json
import hashlib
import sys
from datetime import datetime, timezone

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", 5111))
# N4Y: capture independent cFS TO_LAB debug downlink on UDP/5013.
# The same container owns the "cosmos" DNS alias for both ports.
import threading
import os

def capture_cfs_debug():
    cfs_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    cfs_sock.bind(("0.0.0.0", 5013))
    cfs_sock.settimeout(1.0)
    target = os.path.join(os.path.dirname(sys.argv[1]), "cfs_debug_packets.jsonl")
    print("CFS_DEBUG_5013_LISTENER_READY", flush=True)
    with open(target, "a", buffering=1) as cfs_out:
        while True:
            try:
                data, peer = cfs_sock.recvfrom(65535)
            except socket.timeout:
                continue
            item = {
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "source_ip": peer[0], "source_port": peer[1],
                "length_bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "payload_hex": data.hex()
            }
            cfs_out.write(json.dumps(item) + "\n")
            print("CFS_DEBUG_5013_PACKET", len(data), flush=True)

threading.Thread(target=capture_cfs_debug, daemon=True).start()

sock.settimeout(1.0)

print("UDP_RECORDER_READY", flush=True)

with open(sys.argv[1], "a", buffering=1) as out:
    while True:
        try:
            data, peer = sock.recvfrom(65535)
        except socket.timeout:
            continue

        record = {
            "timestamp_utc": datetime.now(
                timezone.utc
            ).isoformat(),
            "source_ip": peer[0],
            "source_port": peer[1],
            "length_bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "payload_hex": data.hex()
        }

        out.write(json.dumps(record) + "\n")
        print(
            "UDP_PACKET_RECEIVED",
            len(data),
            flush=True
        )
PYUDP

docker run --rm --entrypoint sh "$IMAGE" \
    -c 'command -v python3 >/dev/null' || exit 70

RECORDER_ID=$(docker run -d \
    --label "spaceids.run=$RUNID" \
    --network "$SC_NET" \
    --network-alias cosmos \
    --network-alias active-gs \
    -v "$OUT:$OUT" \
    -w "$OUT" \
    "$IMAGE" \
    python3 -u "$OUT/cosmos_udp_recorder.py" \
    "$OUT/cosmos_packets.jsonl")

IDS+=("$RECORDER_ID")

sleep 2

if [ "$(docker inspect "$RECORDER_ID" \
    --format '{{.State.Running}}')" != true ]; then
    echo "UDP_RECORDER_FAILED"
    docker logs "$RECORDER_ID"
    exit 71
fi

docker exec "$FLIGHT" getent hosts cosmos \
    > "$OUT/cosmos_dns.txt"

echo "=== VERIFY ACTIVE-GS CFS DEBUG DESTINATION ==="
docker exec "$FLIGHT" getent hosts active-gs > "$OUT/active_gs_dns.txt" || {
    echo "ACTIVE_GS_DNS_FAILURE"
    exit 72
}
cat "$OUT/active_gs_dns.txt"
echo "ACTIVE_GS_DNS_OK"
echo "COSMOS_UDP_RECORDER_READY"

echo "=== START NOS3 TRUTH 42 ADAPTER ==="

TRUTH_ID=$(docker run -dit \
    --label "spaceids.run=$RUNID" \
    --network "$SC_NET" \
    --hostname truth42sim \
    --network-alias truth42sim \
    -e TERM=xterm \
    -v "$NOS3/sims/build:$NOS3/sims/build" \
    -w "$BIN" \
    "$IMAGE" \
    ./nos3-single-simulator \
    -f nos3-simulator.xml truth42sim)

IDS+=("$TRUTH_ID")

echo "Truth adapter launched. Inspect its health after starting hardware."

echo "=== START HARDWARE SIMULATORS ==="

SIMULATORS=(
    generic-css-sim
    generic-eps-sim
    generic-fss-sim
    gps
    generic-imu-sim
    generic-mag-sim
    generic-reactionwheel-sim0
    generic-reactionwheel-sim1
    generic-reactionwheel-sim2
    generic-radio-sim
    sample-sim
    generic-star-tracker-sim
    generic-thruster-sim
    generic-torquer-sim
)

: > "$OUT/hardware_container_ids.tsv"

for SIM in "${SIMULATORS[@]}"; do
    RADIO_ALIASES=()
    if [ "$SIM" = "generic-radio-sim" ]; then
        RADIO_ALIASES=(--network-alias radio-sim)
    fi

    ID=$(docker run -dit \
        --label "spaceids.run=$RUNID" \
        --network "$SC_NET" \
        "${RADIO_ALIASES[@]}" \
        -e TERM=xterm \
        -v "$NOS3/sims/build:$NOS3/sims/build" \
        -w "$BIN" \
        "$IMAGE" \
        ./nos3-single-simulator \
        -f nos3-simulator.xml "$SIM")

    IDS+=("$ID")
    printf '%s\t%s\n' "$SIM" "$ID" \
        >> "$OUT/hardware_container_ids.tsv"
    echo "Started: $SIM"
done


echo "=== RADIO AND CRYPTOLIB NAME RESOLUTION ==="

RADIO_ID=""
while IFS=$'\t' read -r SIM ID; do
    if [ "$SIM" = "generic-radio-sim" ]; then
        RADIO_ID="$ID"
        break
    fi
done < "$OUT/hardware_container_ids.tsv"

if [ -n "$RADIO_ID" ]; then
    docker exec "$RADIO_ID" sh -c \
        'getent hosts radio-sim cryptolib nos-fsw' \
        > "$OUT/radio_dns.txt" 2>&1 || true

    cat "$OUT/radio_dns.txt"
fi

echo "=== 42/TRUTH AND CLIENT-SIDE INTEGRATION AUDIT ==="
sleep 15
docker logs --timestamps "$FORTYTWO_ID" > "$OUT/fortytwo.log" 2>&1 || true
docker logs --timestamps "$TRUTH_ID" > "$OUT/truth42sim.log" 2>&1 || true
printf '42_status=%s\n' "$(docker inspect "$FORTYTWO_ID" --format '{{.State.Status}}')" | tee "$OUT/42_status.txt"
printf 'truth_status=%s\n' "$(docker inspect "$TRUTH_ID" --format '{{.State.Status}}')" | tee "$OUT/truth_status.txt"
grep 'Server is listening on port' "$OUT/fortytwo.log" > "$OUT/42_listeners.txt" || true
printf '42_listener_count=%s\n' "$(wc -l < "$OUT/42_listeners.txt")"
# Save the complete observed listener sequence, not only the last listener.
cat "$OUT/42_listeners.txt"
# Read real client logs; never actively connect to dedicated 42 sockets.
for SIM in gps generic-imu-sim generic-css-sim generic-fss-sim generic-mag-sim generic-star-tracker-sim; do
    ID=$(awk -F '\t' -v n="$SIM" '$1 == n {print $2}' "$OUT/hardware_container_ids.tsv")
    if [ -n "$ID" ]; then
        docker logs "$ID" > "$OUT/42client_${SIM}.log" 2>&1 || true
        echo "--- $SIM ---"
        grep -Ei 'Successfully connected|Connection refused|Data point|Parsing exception|nan|inf|error' "$OUT/42client_${SIM}.log" | tail -n 8 || true
    fi
done
printf 'truth_data_point_lines=%s\n' "$(grep -c 'Data point:' "$OUT/truth42sim.log" || true)" | tee "$OUT/truth_count.txt"
# Evidence gate requires client-level evidence, not process survival.
if grep -q 'Data point:' "$OUT/truth42sim.log"; then
    echo "TRUTH_DATA_POINT_LOG_OBSERVED"
else
    echo "TRUTH_DATA_NOT_YET_OBSERVED"
fi

echo "=== HARDWARE INITIALIZATION OBSERVATION ==="
sleep 20

: > "$OUT/hardware_status.tsv"

while IFS=$'\t' read -r SIM ID; do
    STATUS=$(docker inspect "$ID" \
        --format '{{.State.Status}}' 2>/dev/null || echo missing)

    EXITCODE=$(docker inspect "$ID" \
        --format '{{.State.ExitCode}}' 2>/dev/null || echo unknown)

    docker logs --timestamps "$ID" \
        > "$OUT/hardware_${SIM}.log" 2>&1 || true

    printf '%s\t%s\t%s\n' "$SIM" "$STATUS" "$EXITCODE" \
        >> "$OUT/hardware_status.tsv"
done < "$OUT/hardware_container_ids.tsv"

cat "$OUT/hardware_status.tsv"

echo "=== OBSERVE STARTUP ==="

for I in $(seq 1 12); do
    sleep 5

    docker logs "$FLIGHT" > "$OUT/cfs.log" 2>&1 || true
    docker logs "$DRIVER" > "$OUT/time_driver.log" 2>&1 || true

    STATE=$(docker inspect "$FLIGHT" \
        --format '{{.State.Status}}')

    printf "t=%ss cfs=%s lines=%s\n" \
        "$((I * 5))" \
        "$STATE" \
        "$(wc -l < "$OUT/cfs.log")"

    if grep -q 'entering OPERATIONAL state' "$OUT/cfs.log"; then
        break
    fi

    if [ "$STATE" != running ]; then
        break
    fi
done

echo "=== SAVE SERVICE AND NETWORK EVIDENCE ==="

docker inspect "${IDS[@]}" \
    --format '{{.Name}} {{.State.Status}} exit={{.State.ExitCode}}' \
    > "$OUT/states.txt"

docker inspect "${IDS[@]}" \
    > "$OUT/containers.json"

docker network inspect "$CORE_NET" "$SC_NET" \
    > "$OUT/networks.json"

docker logs --timestamps "$SERVER" \
    > "$OUT/nos_engine.log" 2>&1 || true

echo "=== GENERATE SUMMARY ==="

python3 - "$OUT" <<'PY'
import json
import pathlib
import re
import sys

d = pathlib.Path(sys.argv[1])
cfs = (d / "cfs.log").read_text(errors="replace")
driver = (d / "time_driver.log").read_text(errors="replace")

core_ready = "entering CORE_READY state" in cfs
operational = "entering OPERATIONAL state" in cfs

result = {
    "stage": "SPACEIDS_N4Z",
    "time_endpoint_tcp_reachable":
        "TIME_ENDPOINT_TCP_REACHABLE" in
        (d / "time_endpoint_status.txt").read_text(),
    "core_ready": core_ready,
    "operational": operational,
    "cfs_log_lines": len(cfs.splitlines()),
    "driver_log_lines": len(driver.splitlines()),
    "clock_ticks_independently_verified": False,
    "telemetry_packets_verified": False,
    "verdict": (
        "CFS_OPERATIONAL_MARKER_OBSERVED"
        if operational
        else "STARTUP_NOT_YET_RESOLVED"
    )
}

(d / "summary.json").write_text(
    json.dumps(result, indent=2) + "\n"
)
print(json.dumps(result, indent=2))
PY

echo "=== APPLICATION HEALTH AUDIT ==="

python3 - "$OUT" <<'PYAUDIT'
from pathlib import Path
import json
import sys

d = Path(sys.argv[1])
log = (d / "cfs.log").read_text(errors="replace")

patterns = {
    "core_ready": "entering CORE_READY state",
    "operational": "entering OPERATIONAL state",
    "startup_initialization_warning":
        "Startup Sync failed - Applications may not have all initialized",
    "startup_running_warning":
        "Startup Sync failed - Applications may not have all started",
    "evs_file_create_error": "FILE CREATE error",
    "mission_manager_restore_error":
        "Cannot Open /data/mgr.bin",
    "mission_manager_safe_mode": "returning to SAFE MODE",
}

report = {key: value in log for key, value in patterns.items()}

report["verdict"] = (
    "OPERATIONAL_WITH_WARNINGS"
    if report["operational"] and any(
        report[k] for k in (
            "startup_initialization_warning",
            "startup_running_warning",
            "evs_file_create_error",
            "mission_manager_restore_error",
            "mission_manager_safe_mode",
        )
    )
    else "OPERATIONAL_NO_TRACKED_WARNINGS"
    if report["operational"]
    else "OPERATIONAL_NOT_CONFIRMED"
)

(d / "application_health.json").write_text(
    json.dumps(report, indent=2) + "\\n"
)

print(json.dumps(report, indent=2))
PYAUDIT

echo "=== RELEVANT FLIGHT-SOFTWARE MESSAGES ==="

grep -E \
    'CORE_READY|OPERATIONAL|APPS_INIT|CFE_ES_CreateObjects|Error|error|Failed|failed' \
    "$OUT/cfs.log" | tail -n 45 || true

echo "=== TIME DRIVER FINAL MESSAGES ==="
tail -n 25 "$OUT/time_driver.log"


echo "=== HARDWARE AND TIMING INTEGRATION AUDIT ==="

python3 - "$OUT" <<'PYHARDWARE'
from pathlib import Path
import json
import sys

d = Path(sys.argv[1])
cfs = (d / "cfs.log").read_text(errors="replace")

hardware = []
for line in (d / "hardware_status.tsv").read_text().splitlines():
    name, state, exitcode = line.split("\t")
    log = (d / f"hardware_{name}.log").read_text(
        errors="replace"
    )
    hardware.append({
        "name": name,
        "state": state,
        "exit_code": exitcode,
        "log_lines": len(log.splitlines()),
        "terminal_error": "Error opening terminal:" in log,
        "errors": [
            entry for entry in log.splitlines()
            if "error" in entry.lower()
            or "exception" in entry.lower()
        ][:5]
    })

report = {
    "stage": "SPACEIDS_N4T_HARDWARE_INTEGRATION",
    "cfs_core_ready":
        "entering CORE_READY state" in cfs,
    "cfs_operational":
        "entering OPERATIONAL state" in cfs,
    "startup_sync_warnings":
        cfs.count("Startup Sync failed"),
    "nos_bus_set_time_error":
        "set time is not enabled" in cfs,
    "hardware_simulators_requested": len(hardware),
    "hardware_containers_running": sum(
        h["state"] == "running" for h in hardware
    ),
    "hardware": hardware,
    "dynamics_42_integrated": False,
    "telemetry_packets_verified": False,
    "note": (
        "Running hardware containers do not establish "
        "correct bus exchanges or valid physical telemetry."
    ),
}

report["verdict"] = (
    "HARDWARE_PROCESS_INTEGRATION_PASS"
    if report["cfs_operational"]
    and report["hardware_containers_running"] == len(hardware)
    else "HARDWARE_PROCESS_INTEGRATION_INCOMPLETE"
)

(d / "integration_audit.json").write_text(
    json.dumps(report, indent=2) + "\n"
)

print(json.dumps({
    k: v for k, v in report.items() if k != "hardware"
}, indent=2))
PYHARDWARE


echo "=== UDP TELEMETRY CAPTURE AUDIT ==="

docker logs "$RECORDER_ID" \
    > "$OUT/cosmos_recorder.log" 2>&1 || true

python3 - "$OUT" <<'PYAUDIT'
from pathlib import Path
import json
import sys
import hashlib

out = Path(sys.argv[1])
file = out / "cosmos_packets.jsonl"

records = []
if file.exists():
    records = [
        json.loads(line)
        for line in file.read_text().splitlines()
        if line.strip()
    ]

for r in records:
    payload = bytes.fromhex(r["payload_hex"])
    assert len(payload) == r["length_bytes"]
    assert hashlib.sha256(payload).hexdigest() == r["sha256"]

report = {
    "stage": "SPACEIDS_N4T",
    "udp_packets_recorded": len(records),
    "distinct_payloads": len({
        r["sha256"] for r in records
    }),
    "truth_udp_packets_verified": len(records) > 0,
    "packet_semantics_verified": False,
    "flight_software_telemetry_verified": False
}

(out / "telemetry_capture_audit.json").write_text(
    json.dumps(report, indent=2) + "\n"
)

print(json.dumps(report, indent=2))
PYAUDIT

echo "=== N4Z cFS DEBUG TELEMETRY AUDIT ==="
python3 - "$OUT" <<'PYN4ZAUDIT'
from pathlib import Path
from collections import Counter
import hashlib, json, struct, sys
out = Path(sys.argv[1])
p = out / "cfs_debug_packets.jsonl"
records = [json.loads(l) for l in p.read_text().splitlines() if l.strip()] if p.exists() else []
length_bad = 0
hash_bad = 0
ccsds_candidates = 0
ccsds_length_matches = 0
apid_hist = Counter()
for r in records:
    b = bytes.fromhex(r["payload_hex"])
    if len(b) != r["length_bytes"]: length_bad += 1
    if hashlib.sha256(b).hexdigest() != r["sha256"]: hash_bad += 1
    if len(b) >= 6:
        first, sequence, length_field = struct.unpack('>HHH', b[:6])
        if (first >> 13) == 0 and ((first >> 12) & 1) == 0:
            ccsds_candidates += 1
            apid_hist[str(first & 0x7ff)] += 1
            if length_field + 7 == len(b): ccsds_length_matches += 1
report = {
    "stage": "SPACEIDS_N4Z_CFS_DEBUG_CAPTURE",
    "source": "udp/5013:active-gs; separate from truth42sim udp/5111",
    "cfs_udp_datagrams_recorded": len(records),
    "length_mismatches": length_bad,
    "sha256_mismatches": hash_bad,
    "ccsds_primary_header_candidates": ccsds_candidates,
    "ccsds_total_length_matches": ccsds_length_matches,
    "candidate_apid_histogram": dict(apid_hist),
    "flight_software_debug_packets_verified": bool(records) and not (length_bad or hash_bad) and ccsds_length_matches > 0,
    "downlink_enable_command_sent_by_n4z": False,
    "radio_telemetry_verified": False,
    "note": "Existing SC startup sequence enables TO_LAB for active-gs. Zero packets would require investigating the enable timing, UDP routing, and TO_LAB errors. CCSDS header matches alone are not full provenance proof."
}
(out / "n4z_cfs_debug_audit.json").write_text(json.dumps(report, indent=2) + "\n")
print(json.dumps(report, indent=2))
PYN4ZAUDIT

echo "=== RESULTS ==="
echo "$OUT"

cleanup
