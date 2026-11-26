#!/usr/bin/env python3
"""C3 source-contract collector and guarded TO_LAB patch preview. Standard library only."""
import argparse, collections, difflib, hashlib, json, pathlib, re, tempfile, unittest, os, stat
P=pathlib.Path
REL='simulator/nos3/fsw/apps/to_lab/fsw/src/to_lab_app.c'
ANCHOR='status = OS_SocketSendTo(TO_LAB_Global.TLMsockid, SBBufPtr, size, &d_addr);'
OLD=re.compile(r'\s*#ifdef SPACEIDS_TRACE_HOOKS\s*\{\s*CFE_SB_MsgId_t spaceids_mid = CFE_SB_INVALID_MSG_ID;\s*\(void\)CFE_MSG_GetMsgId\(&SBBufPtr->Msg, &spaceids_mid\);\s*OS_printf\("SPACEIDS_WITNESS v=2 stage=TO_LAB_UDP_SEND mid=%u req=%lu rc=%ld\\n",\s*\(unsigned int\)CFE_SB_MsgIdToValue\(spaceids_mid\),\s*\(unsigned long\)size, \(long\)status\);\s*\}\s*#endif')
NEW=r"""
#ifdef SPACEIDS_TRACE_HOOKS
                {
                    static unsigned long long spaceids_c3_id = 0;
                    CFE_SB_MsgId_t spaceids_mid = CFE_SB_INVALID_MSG_ID;
                    CFE_TIME_SysTime_t spaceids_time = CFE_TIME_GetTime();
                    const unsigned char *p = (const unsigned char *)SBBufPtr;
                    (void)CFE_MSG_GetMsgId(&SBBufPtr->Msg, &spaceids_mid);
                    ++spaceids_c3_id;
                    if (size >= 6)
                    {
                        OS_printf("SPACEIDS_WITNESS v=3 stage=TO_LAB_UDP_SEND mid=%u req=%lu rc=%ld id=%llu sec=%lu sub=%lu hdr=%02x%02x%02x%02x%02x%02x\n",
                            (unsigned int)CFE_SB_MsgIdToValue(spaceids_mid),
                            (unsigned long)size, (long)status, spaceids_c3_id,
                            (unsigned long)spaceids_time.Seconds, (unsigned long)spaceids_time.Subseconds,
                            (unsigned)p[0], (unsigned)p[1], (unsigned)p[2], (unsigned)p[3], (unsigned)p[4], (unsigned)p[5]);
                    }
                    else
                    {
                        OS_printf("SPACEIDS_WITNESS v=3 stage=TO_LAB_UDP_SEND mid=%u req=%lu rc=%ld id=%llu sec=%lu sub=%lu hdr=NA\n",
                            (unsigned int)CFE_SB_MsgIdToValue(spaceids_mid),
                            (unsigned long)size, (long)status, spaceids_c3_id,
                            (unsigned long)spaceids_time.Seconds, (unsigned long)spaceids_time.Subseconds);
                    }
                }
#endif"""
def sha(b):return hashlib.sha256(b).hexdigest()
def transform(s):
    if s.count(ANCHOR)!=1 or 'void TO_LAB_forward_telemetry(void)' not in s or '#include "to_lab_app.h"' not in s:raise ValueError('Unexpected TO_LAB source; review required')
    if 'SPACEIDS_WITNESS v=3' in s:raise ValueError('Already patched')
    i=s.index(ANCHOR)+len(ANCHOR);rest=s[i:];m=OLD.match(rest)
    if 'stage=TO_LAB_UDP_SEND' in s and not m:raise ValueError('Unrecognized existing hook; review required')
    out=s[:i]+NEW+rest[m.end() if m else 0:]
    if '#include "cfe_time.h"' not in out:out=out.replace('#include "to_lab_app.h"','#include "to_lab_app.h"\n#include "cfe_time.h"',1)
    return out
RX=re.compile(r'5111|6011|5013|5011|8011|truth42|truth_42|cosmos_packets|cosmos_recorder|TO_LAB_UDP_SEND|recvfrom|SPACEIDS_TRACE_HOOKS',re.I)
def safe_files(directory, skipped):
    def onerror(e):
        skipped.append(dict(path=str(e.filename),error=str(e)))
    for base, dirs, names in os.walk(directory, topdown=True, followlinks=False, onerror=onerror):
        for name in list(dirs):
            p=P(base)/name
            try:
                st=p.lstat()
                if stat.S_ISLNK(st.st_mode) or getattr(st,'st_file_attributes',0)&0x400:
                    dirs.remove(name);skipped.append(dict(path=str(p),error='Skipped link or reparse directory'))
                elif name in {'.git','node_modules','__pycache__'}:
                    dirs.remove(name)
            except OSError as e:
                dirs.remove(name);skipped.append(dict(path=str(p),error=str(e)))
        for name in names:
            p=P(base)/name
            try:
                st=p.lstat()
                if stat.S_ISLNK(st.st_mode) or getattr(st,'st_file_attributes',0)&0x400:
                    skipped.append(dict(path=str(p),error='Skipped link or reparse file'));continue
                if stat.S_ISREG(st.st_mode):yield p
            except OSError as e:skipped.append(dict(path=str(p),error=str(e)))

def collect(root):
    sim=root/'simulator'; nos=sim/'nos3'; skipped=[]
    paths=list(sim.glob('*.sh'))+list(sim.glob('*.py'))
    selected=[nos/'cfg',nos/'components'/'generic_radio',nos/'fsw'/'apps'/'to_lab',nos/'sim',nos/'gsw',nos/'components'/'truth_42',nos/'components'/'truth_42_sim']
    for p in safe_files(nos,skipped):
        if any(d in p.parents for d in selected) or 'truth' in p.name.lower() or 'recorder' in p.name.lower():paths.append(p)
    # Include project-level launchers, which may define the recorder bind ports.
    paths.extend(root.glob('*.py'));paths.extend(root.glob('*.ps1'));paths.extend(root.glob('*.sh'))
    files=[]
    for p in sorted(set(paths)):
        if p.suffix.lower() not in {'.sh','.ps1','.py','.c','.cpp','.h','.hpp','.xml','.rb','.txt','.json','.yaml','.yml','.cfg','.cmake'}:continue
        try:
            if p.stat().st_size>2_000_000:continue
            b=p.read_bytes()
        except OSError as e:
            skipped.append(dict(path=str(p),error=str(e)));continue
        lines=b.decode('utf8',errors='replace').splitlines();hit=[i for i,s in enumerate(lines) if RX.search(s)]
        if not hit:continue
        idx=sorted(set(j for i in hit for j in range(max(0,i-5),min(len(lines),i+6))))
        files.append(dict(path=p.relative_to(root).as_posix(),sha256=sha(b),excerpts=[dict(line=j+1,text=lines[j]) for j in idx],full_text='\n'.join(lines) if p.parent==sim or p.name=='to_lab_app.c' else None))
    captures=[]
    for group in ('n4t','n4y','n4z','n5b'):
        for run in sorted((root/'results'/group).glob('*')):
            try:
                if not run.is_dir():continue
            except OSError as e:
                skipped.append(dict(path=str(run),error=str(e)));continue
            for name in ('cosmos_packets.jsonl','cfs_debug_packets.jsonl','crypto_ground_6011.jsonl'):
                p=run/name
                try:
                    if not p.is_file():continue
                    f=p.open(encoding="utf8")
                except OSError as e:
                    skipped.append(dict(path=str(p),error=str(e)));continue
                endpoints=collections.Counter();sizes=collections.Counter();n=bad=0
                with f:
                    for line in f:
                        if not line.strip():continue
                        try:
                            r=json.loads(line);b=bytes.fromhex(r['payload_hex'])
                            if len(b)!=int(r['length_bytes']) or sha(b)!=r['sha256']:raise ValueError('integrity')
                        except (KeyError,ValueError,TypeError):bad+=1;continue
                        n+=1;endpoints[str((r.get('source_ip'),r.get('source_port'),r.get('destination_ip'),r.get('destination_port')))]+=1;sizes[len(b)]+=1
                captures.append(dict(path=p.relative_to(root).as_posix(),records=n,rejected=bad,endpoints=dict(endpoints),sizes=dict(sizes)))
    return dict(source_files=files,captures=captures,skipped_paths=skipped,limitations=['Configuration alone is not runtime route proof.','Source port is not receiver bind port.','No decapsulation attempted without established source contract.'])
class Tests(unittest.TestCase):
    def test_preview(self):
        s='#include "to_lab_app.h"\nvoid TO_LAB_forward_telemetry(void)\n{\n'+ANCHOR+'\n}';p=transform(s);self.assertEqual(p.count(ANCHOR),1);self.assertIn('CFE_TIME_GetTime',p)
    def test_guard(self):
        with self.assertRaises(ValueError):transform('no anchor')
    def test_broken_link(self):
        with tempfile.TemporaryDirectory() as d:
            r=P(d);p=r/"simulator/nos3/cfg";p.mkdir(parents=True);(p/"valid.xml").write_text("<cosmos-port>5111</cosmos-port>")
            try:(p/"broken").symlink_to(p/"missing")
            except (OSError,NotImplementedError):self.skipTest("Symlinks unavailable")
            result=collect(r);self.assertEqual(len(result["source_files"]),1);self.assertTrue(result["skipped_paths"])
    def test_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            r=P(d);p=r/'simulator/nos3/cfg/sims/nos3-simulator.xml';p.parent.mkdir(parents=True);p.write_text('<cosmos-port>5111</cosmos-port>');self.assertEqual(len(collect(r)['source_files']),1)
def main():
    a=argparse.ArgumentParser();a.add_argument('--root',default='.');a.add_argument('--out',default='results/c3_prepare');a.add_argument('--test-only',action='store_true');x=a.parse_args();t=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    if not t.wasSuccessful():return 1
    if x.test_only:return 0
    root=P(x.root).resolve();out=root/x.out;out.mkdir(parents=True,exist_ok=True);r=collect(root);src=root/REL
    try:
        raw=src.read_bytes();s=raw.decode('utf8');p=transform(s);preview=out/'to_lab_app.preview.c';preview.write_bytes(p.encode('utf8'));(out/'instrument.diff').write_text(''.join(difflib.unified_diff(s.splitlines(True),p.splitlines(True),fromfile=REL,tofile=REL)),encoding='utf8');r['instrumentation']=dict(status='PREVIEW_ONLY_NOT_COMPILED',source_sha256=sha(raw),preview_sha256=sha(preview.read_bytes()),timestamp='cFS mission time after socket send; not UTC',limitations=['Raw header bytes require offline validation','No payload digest logged','Counter is run-local'])
    except (OSError,ValueError) as e:r['instrumentation']=dict(status='BLOCKED',error=str(e))
    report=out/'source_contract.json';report.write_text(json.dumps(r,indent=2)+'\n',encoding='utf8');print('SOURCE_FILES',len(r['source_files']),'CAPTURES',len(r['captures']),'INSTRUMENTATION',r['instrumentation']['status'],'REPORT',report);return 0
if __name__=='__main__':raise SystemExit(main())
