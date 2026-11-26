#!/usr/bin/env python3
"""C3 guarded WSL campaign. Build in existing trace build cache, restore source,
copy V8 to isolated C3 stage, then run six separate N4Z executions.
No baseline or V8 staging modification. Stop on failed run; retain receipts.
"""
import argparse, collections, hashlib, json, pathlib, re, shutil, subprocess, sys, unittest, datetime
P=pathlib.Path
ROOT='/mnt/d/Articles/SpaceIDS/SpaceIDS-Project'
SOURCE='f02cd1af0aadc3316c06aa830c08d42009873d5b9131d17109dbcb6fd3268988'
PREVIEW='af723b1e33447a65ce30ad29132a09260b4143fe4a2d7462b5992d6ba734c8f9'
LAUNCH='02b9afcd1b4b078e5ac0d3e226b8f3704ffd9ca8a3ede717e87a5cb0065abf14'
V8={'cf/ci.so':'4c78a15fe5cf46555dd2ae0e36037722017fcd9bcc4469c68f5c0f544733abcf','cf/to.so':'3ef29fbfe834ff2432ae75a791ae33d957ec6765e2873ad8122c85f0324c537f','core-cpu1':'f4ad2efed4ce9f13f54ac67f9aa3d3bae8dca4fbf592ff33c44a3f0cb0955c97','cf/to_lab.so':'88b8c2976120fac704c66835a3e91922b7040b7aad59865c9bef65f6f12cc4ee'}
BASE={'cf/ci.so':'7cda63bd0e30b086c98773b22c7a31b65da5295371b990820650e0f33cb99854','cf/to.so':'2384cefa19cfad6d78ee3d031c624d6fb9a194c768a5b3c294db3221a9f76826','core-cpu1':'d75ae38725e7ce939606a94a57ff24a39b66e490b6214a18f127992330a62fcc'}
IMAGE='ivvitc/nos3-64:20260619'
RX=re.compile(r'SPACEIDS_WITNESS v=3 stage=TO_LAB_UDP_SEND mid=(\d+) req=(\d+) rc=(-?\d+) id=(\d+) sec=(\d+) sub=(\d+) hdr=([0-9a-fA-F]{12}|NA)(?:\s|$)')
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None
def hashes(p,keys):return {k:sha(p/k) for k in keys}
def require(ok,msg):
    if not ok:raise RuntimeError(msg)
def write(p,obj):p.write_text(json.dumps(obj,indent=2)+'\n',encoding='utf8')
def stream(cmd,log,root):
    with log.open('w',encoding='utf8') as f:
        with subprocess.Popen(cmd,cwd=root,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,errors='replace') as proc:
            for line in proc.stdout:
                f.write(line);f.flush();print(line,end='',flush=True)
            return proc.wait()
def launch_text(s,stage,runid):
    before='FSW="$NOS3/fsw/build_spaceids_trace_v8_stage/cpu1"'; old='RUNID="n4z_$(date -u +%Y%m%dT%H%M%SZ)_${RANDOM}"'
    require(s.count(before)==1 and s.count(old)==1,'Launcher anchors changed')
    require(re.fullmatch(r'n4z_c3_[A-Za-z0-9_]+',runid),'Invalid run id')
    require(re.fullmatch(r'build_spaceids_c3_[A-Za-z0-9_]+',stage),'Invalid stage')
    return s.replace(before,f'FSW="$NOS3/fsw/{stage}/cpu1"',1).replace(old,f'RUNID="{runid}"',1)
def header(b,n):
    if len(b)<6:return None
    a,s,l=(int.from_bytes(b[i:i+2],'big') for i in (0,2,4))
    return (a,s&16383,b[:6].hex()) if a>>13==0 and l+7==n else None
def sig(rows,fields):
    c=collections.Counter(tuple(r[k] for k in fields) for r in rows if all(r[k] is not None for k in fields));return dict(eligible=sum(c.values()),distinct=len(c),singleton_records=sum(v==1 for v in c.values()),repeated_records=sum(v for v in c.values() if v>1))
def audit(run):
    rows=[];bad=0
    for line in (run/'cfs.log').read_text(errors='replace').splitlines():
        if 'SPACEIDS_WITNESS v=3 stage=TO_LAB_UDP_SEND' not in line:continue
        m=RX.search(line)
        if not m:bad+=1;continue
        mid,n,rc,i,sec,sub=map(int,m.groups()[:6]);h=header(bytes.fromhex(m[7]),n) if m[7]!='NA' else None
        rows.append(dict(mid=mid,req=n,rc=rc,id=i,sec=sec,sub=sub,header=h[2] if h else None,seq=h[1] if h else None,wire_mid=h[0] if h else None))
    d=[]; rejected=0
    for line in (run/'cfs_debug_packets.jsonl').read_text().splitlines():
        try:
            r=json.loads(line);b=bytes.fromhex(r['payload_hex']);require(len(b)==r['length_bytes'] and hashlib.sha256(b).hexdigest()==r['sha256'],'capture integrity');h=header(b,len(b));d.append(h[2] if h else None)
        except (ValueError,KeyError,TypeError,RuntimeError):rejected+=1
    a=collections.Counter(r['header'] for r in rows if r['header'] and r['rc']==r['req']);b=collections.Counter(x for x in d if x);common=a.keys()&b.keys()
    base=('mid','req','rc');fields={'base':base,'base_timestamp':base+('sec','sub'),'base_sequence':base+('seq',),'base_header':base+('header',),'base_header_timestamp':base+('header','sec','sub'),'event_counter':('id',)}
    return dict(attempts=len(rows),malformed=bad,full_sends=sum(r['req']==r['rc'] for r in rows),negative_rc=sum(r['rc']<0 for r in rows),header_valid=sum(r['header'] is not None for r in rows),counter_contiguous=bool(rows) and [r['id'] for r in rows]==list(range(1,len(rows)+1)),signatures={k:sig(rows,v) for k,v in fields.items()},debug_records=len(d),debug_rejected=rejected,debug_valid=sum(x is not None for x in d),full_send_header_candidates=sum(a[k] for k in common),mutually_unique_header_pairs=sum(a[k]==b[k]==1 for k in common),cfs_sha256=sha(run/'cfs.log'),debug_sha256=sha(run/'cfs_debug_packets.jsonl'))
class Tests(unittest.TestCase):
    def test_header(self):self.assertEqual(header(bytes.fromhex('0808c0030003'),10),(2056,3,'0808c0030003'));self.assertIsNone(header(bytes.fromhex('0808c0030003'),9))
    def test_transform(self):
        s='FSW="$NOS3/fsw/build_spaceids_trace_v8_stage/cpu1"\nRUNID="n4z_$(date -u +%Y%m%dT%H%M%SZ)_${RANDOM}"';self.assertIn('n4z_c3_test',launch_text(s,'build_spaceids_c3_test','n4z_c3_test'));self.assertRaises(RuntimeError,launch_text,s+s,'build_spaceids_c3_test','n4z_c3_test')
    def test_sig(self):self.assertEqual(sig([{'a':1},{'a':1},{'a':2}],('a',))['singleton_records'],1)
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--root',default=ROOT);ap.add_argument('--mode',choices=['build','pilot','remaining']);ap.add_argument('--test-only',action='store_true');a=ap.parse_args()
    if not unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful():return 1
    if a.test_only:return 0
    root=P(a.root).resolve();require(sys.platform.startswith('linux') and str(root)==ROOT,'Run in WSL at verified project path');require(a.mode,'Specify --mode');nos=root/'simulator/nos3';fsw=nos/'fsw';src=fsw/'apps/to_lab/fsw/src/to_lab_app.c';child=fsw/'build_spaceids_trace_v2/amd64-nos3/default_cpu1';candidate=child/'apps/to_lab/to_lab.so';v8=fsw/'build_spaceids_trace_v8_stage/cpu1';baseline=fsw/'build/exe/cpu1';launcher=root/'simulator/spaceids_n4z_instrumented_v8.sh';stage=fsw/'build_spaceids_c3_template/cpu1';out=root/'results/c3_campaign';out.mkdir(parents=True,exist_ok=True);report=out/'build_report.json'
    require(hashes(v8,V8)==V8 and hashes(baseline,BASE)==BASE,'Verified deployment hashes changed');require(sha(src)==SOURCE and sha(launcher)==LAUNCH,'Source or launcher hash changed')
    if a.mode=='build':
        require(not stage.parent.exists() and not report.exists(),'C3 build already exists; do not overwrite');preview=root/'to_lab_app.preview.c';require(sha(preview)==PREVIEW,'Preview missing or hash mismatch');require((child/'CMakeCache.txt').is_file() and (child/'Makefile').is_file() and candidate.is_file(),'Missing existing build inputs');require(any('SPACEIDS_TRACE_HOOKS' in p.read_text(errors='replace') for p in (child/'apps/to_lab').rglob('flags.make')),'Trace compilation flag missing')
        original=src.read_bytes();backup=out/'to_lab_app.original.c';backup.write_bytes(original);r={'status':'BUILD_FAILED','original_source_sha256':SOURCE,'preview_sha256':PREVIEW,'launcher_sha256':LAUNCH,'previous_build_artifact_sha256':sha(candidate)}
        try:
            src.write_bytes(preview.read_bytes());rc=stream(['docker','run','--rm','--entrypoint','/bin/bash','-v',f'{nos}:{nos}','-w',str(fsw),IMAGE,'-c','set -e; cmake --build "$1" --target to_lab --parallel 2','c3',str(child)],out/'build.log',root);r['build_rc']=rc;require(rc==0,'Build failed');require(b'SPACEIDS_WITNESS v=3 stage=TO_LAB_UDP_SEND' in candidate.read_bytes(),'Compiled v3 marker absent');shutil.copytree(v8,stage,symlinks=True);dest=stage/'cf/to_lab.so';require(not dest.is_symlink(),'Unexpected staged symlink');shutil.copy2(candidate,dest);r['stage_hashes']=hashes(stage,V8);require(all(r['stage_hashes'][k]==V8[k] for k in V8 if k!='cf/to_lab.so'),'Stage integrity mismatch');r['status']='STAGED_NOT_LAUNCHED'
        finally:
            src.write_bytes(original);r['source_restored']=sha(src)==SOURCE;r['baseline_unchanged']=hashes(baseline,BASE)==BASE;r['v8_unchanged']=hashes(v8,V8)==V8;write(report,r)
        print('BUILD_REPORT',report);return 0
    r=json.loads(report.read_text());require(r['status']=='STAGED_NOT_LAUNCHED' and r['source_restored'] and r['baseline_unchanged'] and r['v8_unchanged'] and hashes(stage,V8)==r['stage_hashes'],'Stage not verified')
    campaign=out/'campaign_report.json';state=json.loads(campaign.read_text()) if campaign.exists() else {'runs':[],'build_report_sha256':sha(report)};require(state['build_report_sha256']==sha(report),'Build receipt changed')
    require((a.mode=='pilot' and not state['runs']) or (a.mode=='remaining' and len(state['runs'])==1 and state['runs'][0]['status']=='PASS'),'Pilot required; no silent retries or overwrites')
    for i in range(1 if a.mode=='pilot' else 2,2 if a.mode=='pilot' else 7):
        tag=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')+f'_{i:02d}';name='build_spaceids_c3_'+tag;rid='n4z_c3_'+tag;run=root/'results/n4z'/rid;local=fsw/name/'cpu1';script=out/(rid+'.sh');require(not run.exists() and not local.parent.exists() and not script.exists(),'Run path already exists');shutil.copytree(stage,local,symlinks=True);require(hashes(local,V8)==r['stage_hashes'],'Run stage mismatch');script.write_text(launch_text(launcher.read_text(),name,rid));entry={'run':rid,'status':'FAILED','launcher_sha256':sha(script),'stage_hashes':hashes(local,V8)};state['runs'].append(entry);write(campaign,state)
        try:
            entry['exit_code']=stream(['bash',str(script)],out/(rid+'.log'),root);require(entry['exit_code']==0,'Launcher failed');entry['audit']=audit(run);q=entry['audit'];require(json.loads((run/'summary.json').read_text()).get('operational') is True,'cFS not operational');require(q['attempts']>0 and q['malformed']==0 and q['counter_contiguous'] and q['debug_records']>0 and q['debug_rejected']==0,'Witness or capture gate failed');require(hashes(local,V8)==r['stage_hashes'] and hashes(v8,V8)==V8 and hashes(baseline,BASE)==BASE,'Deployment integrity failure');entry['status']='PASS'
        finally:write(campaign,state)
    print('CAMPAIGN_REPORT',campaign);return 0
if __name__=='__main__':
    try:raise SystemExit(main())
    except Exception as e:print('STOP:',e,file=sys.stderr);raise SystemExit(1)
