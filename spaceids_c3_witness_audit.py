#!/usr/bin/env python3
"""Audit canonical v3 witness logs, separately by run; never pool log copies."""
import argparse, collections, hashlib, json, pathlib, re, unittest
P=pathlib.Path
RX=re.compile(r'SPACEIDS_WITNESS v=3 stage=TO_LAB_UDP_SEND mid=(\d+) req=(\d+) rc=(-?\d+) id=(\d+) sec=(\d+) sub=(\d+) hdr=([0-9a-fA-F]{12}|NA)(?:\s|$)')
def parse(line):
    m=RX.search(line)
    if not m:return None
    mid,req,rc,i,sec,sub=map(int,m.groups()[:6]);hdr=m[7];row=dict(mid=mid,req=req,rc=rc,id=i,sec=sec,sub=sub,header=None,sequence=None,apid=None)
    if hdr!='NA':
        b=bytes.fromhex(hdr);a,s,n=(int.from_bytes(b[j:j+2],'big') for j in (0,2,4))
        if a>>13==0 and n+7==req:row.update(header=hdr.lower(),sequence=s&16383,apid=a&2047)
    return row
def signatures(rows,fields):
    c=collections.Counter(tuple(r[k] for k in fields) for r in rows if all(r[k] is not None for k in fields));return dict(eligible=sum(c.values()),distinct=len(c),singleton_records=sum(v==1 for v in c.values()),repeated_records=sum(v for v in c.values() if v>1))
def audit(p):
    raw=p.read_bytes();lines=raw.decode('utf8',errors='replace').splitlines();rows=[r for line in lines if (r:=parse(line)) is not None];bad=sum('SPACEIDS_WITNESS v=3 stage=TO_LAB_UDP_SEND' in l and parse(l) is None for l in lines);ids=[r['id'] for r in rows];base=('mid','req','rc');fields={'base':base,'base_timestamp':base+('sec','sub'),'base_sequence':base+('sequence',),'base_header':base+('header',),'base_header_timestamp':base+('header','sec','sub'),'event_counter':('id',)}
    return dict(path=str(p),sha256=hashlib.sha256(raw).hexdigest(),attempts=len(rows),malformed=bad,full_sends=sum(r['req']==r['rc'] for r in rows),header_valid=sum(r['header'] is not None for r in rows),counter_contiguous_from_one=ids==list(range(1,len(ids)+1)) if ids else False,signatures={k:signatures(rows,v) for k,v in fields.items()})
class Tests(unittest.TestCase):
    def test_parse(self):
        r=parse('SPACEIDS_WITNESS v=3 stage=TO_LAB_UDP_SEND mid=8 req=10 rc=10 id=1 sec=1 sub=2 hdr=0808c0030003');self.assertEqual(r['sequence'],3);self.assertEqual(r['apid'],8)
    def test_collision(self):
        self.assertEqual(signatures([{'a':1},{'a':1},{'a':2}],('a',))['singleton_records'],1)
def main():
    a=argparse.ArgumentParser();a.add_argument('--root',default='.');a.add_argument('--run',action='append',default=[]);a.add_argument('--out',default='results/c3_witness/report.json');a.add_argument('--test-only',action='store_true');x=a.parse_args();t=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    if not t.wasSuccessful():return 1
    if x.test_only:return 0
    root=P(x.root).resolve();base=root/'results/n4z';paths=[]
    for name in x.run:
        if not re.fullmatch(r'n4z_[A-Za-z0-9_]+',name):raise ValueError('Invalid run ID')
        paths.append(base/name/'cfs.log')
    if len(set(paths))!=len(paths):raise ValueError('Duplicate run IDs')
    if not paths:raise ValueError('Supply explicit --run IDs from new campaign')
    runs=[audit(p) if p.is_file() else dict(path=str(p),attempts=0,error='missing canonical log') for p in paths];out=root/x.out;out.parent.mkdir(parents=True,exist_ok=True);r=dict(runs=runs,requested_runs=len(paths),nonempty_runs=sum(v['attempts']>0 for v in runs),limitations=['Uniqueness is within run, not delivery.','Counter gaps may indicate missing logging or application restart.','Time is cFS mission time, not UTC.']);out.write_text(json.dumps(r,indent=2)+'\n');print('REPORT',out);return 0
if __name__=='__main__':raise SystemExit(main())
