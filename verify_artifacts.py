import hashlib
from pathlib import Path

root = Path(__file__).resolve().parent

manifest = root / "ARTIFACT-SHA256.txt"

count = 0
failures = []

for line in manifest.read_text(encoding="utf-8").splitlines():
    if not line.strip():
        continue

    expected, name = line.split("  ", 1)
    path = (root / name).resolve()

    if not path.is_relative_to(root) or not path.is_file():
        failures.append(name)
        continue

    actual = hashlib.sha256(path.read_bytes()).hexdigest()

    if actual != expected:
        failures.append(name)

    count += 1

if failures:
    for item in failures:
        print("[FAIL]", item)
    raise SystemExit(1)

print("Verified artifacts:", count)
print("ARTIFACT_INTEGRITY_PASS")
