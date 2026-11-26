#!/usr/bin/env python3
"""Read-only archive audit. Header candidates are not authenticated packet identities.
Python 3.10+, standard library. No simulator or network access required.
"""
import argparse, collections as C, datetime as DT, hashlib, json, pathlib, re, struct, unittest

W = re.compile(r'SPACEIDS_WITNESS\s+v=(\d+)\s+stage=TO_LAB_UDP_SEND\b(.*)')
KV = re.compile(r'\b([A-Za-z_][A-Za-z_0-9]*)=([^\s]+)')
ISO = re.compile(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)')

def sha(b): return hashlib.sha256(b).hexdigest()
def timeval(s):
    try:
        t=DT.datetime.fromisoformat(str(s).replace('Z','+00:00'))
        return t.timestamp() if t.tzinfo else None
    except (ValueError,TypeError,OverflowError): return None

def signature(rows, fields):
    vals=[tuple(r[f] for f in fields) for r in rows if all(r.get(f) is not None for f in fields)]
    c=C.Counter(vals)
    return dict(eligible=len(vals),distinct=len(c),singleton_records=sum(n==1 for n in c.values()),repeated_records=sum(n for n in c.values() if n>1))

def local(path):
    rows=[]; malformed=0
    for i,line in enumerate(path.open(encoding='utf-8',errors='replace'),1):
        m=W.search(line)
        if not m: continue
        r=dict(KV.findall(m[2])); r['version']=m[1]
        try:
            for k in ('mid','req','rc'): r[k]=int(r[k],0) if r[k].lower().startswith('0x') else int(r[k])
        except (KeyError,ValueError): malformed+=1; continue
        t=ISO.search(line[:m.start()]); r['timestamp']=next((r[k] for k in ('timestamp_utc','timestamp','time_utc') if k in r), t[0] if t else None)
        r['sequence']=next((r[k] for k in ('seq','sequence','sequence_count','ccsds_seq') if k in r),None)
        r['line']=i; rows.append(r)
    if not rows and not malformed: return None
    return dict(path=str(path),sha256=sha(path.read_bytes()),attempts=len(rows),malformed=malformed,versions=dict(C.Counter(r['version'] for r in rows)),success=sum(r['req']==r['rc'] for r in rows),signatures={name:signature(rows,fields) for name,fields in [('base',('mid','req','rc')),('base_timestamp',('mid','req','rc','timestamp')),('base_sequence',('mid','req','rc','sequence')),('base_timestamp_sequence',('mid','req','rc','timestamp','sequence'))]},field_names=sorted(set().union(*(r.keys() for r in rows)) if rows else []))

def readcap(path):
    if not path.is_file(): return [],dict(exists=False,records=0,rejected=0)
    rows=[]; bad=C.Counter()
    for i,line in enumerate(path.open(encoding='utf-8'),1):
        if not line.strip(): continue
        try:
            r=json.loads(line); b=bytes.fromhex(r['payload_hex'])
            if len(b)!=int(r['length_bytes']): raise ValueError('length')
            if sha(b)!=r['sha256']: raise ValueError('hash')
            rows.append(dict(line=i,data=b,t=timeval(r.get('timestamp_utc')),timestamp=r.get('timestamp_utc')))
        except (ValueError,KeyError,TypeError,AttributeError): bad['invalid_record_or_integrity']+=1
    return rows,dict(exists=True,sha256=sha(path.read_bytes()),records=len(rows),rejected=sum(bad.values()),reject_reasons=dict(bad))

def parse(b,off,require_secondary=True):
    if len(b)-off<7:return None
    ident,seq,n=struct.unpack_from('>HHH',b,off); size=n+7
    # CCSDS v0, telemetry, secondary header present (cFS telemetry profile).
    if ident>>13 or ident&0x1000 or (require_secondary and not ident&0x800) or size>len(b)-off:return None
    return dict(offset=off,mid=ident,apid=ident&2047,flags=seq>>14,seq=seq&16383,size=size,packet=b[off:off+size])

def candidates(rows,mode,maxoff=48,require_secondary=True):
    out=[]; ambiguous=0; offsets=C.Counter(); eligible=0
    for r in rows:
        b=r['data']; a=[]
        for off in range(min(maxoff,len(b)-7)+1):
            if mode=='direct' and off:break
            p=parse(b,off,require_secondary)
            if p is not None and (mode=='contained' or off+p['size']==len(b)):
                a.append(p);offsets[off]+=1
        if a:eligible+=1
        if len(a)>1:ambiguous+=1
        # Only unambiguous structural candidates in primary matching; report rejected ambiguous separately.
        if len(a)==1:out.append(dict(r,**a[0]))
    return out,dict(eligible_records=eligible,unique_boundary_records=len(out),ambiguous_boundary_records=ambiguous,offset_counts=dict(sorted(offsets.items())))

def compare(g,d,key,window=None):
    idx=C.defaultdict(list); rev=C.defaultdict(list)
    for x in d:idx[key(x)].append(x)
    for x in g:rev[key(x)].append(x)
    edges=0; gh=0; dh=set(); unique=0; pairs=[]; comparable=0
    for x in g:
        if window is not None and x['t'] is None:continue
        comparable+=1
        ys=[y for y in idx[key(x)] if window is None or (y['t'] is not None and abs(x['t']-y['t'])<=window)]
        if not ys:continue
        edges+=len(ys);gh+=1;dh.update(y['line'] for y in ys)
        if len(ys)==1:
            y=ys[0]; back=[z for z in rev[key(y)] if window is None or (z['t'] is not None and y['t'] is not None and abs(z['t']-y['t'])<=window)]
            if len(back)==1:
                unique+=1
                if len(pairs)<10:pairs.append(dict(ground_line=x['line'],debug_line=y['line'],ground_offset=x['offset'],debug_offset=y['offset'],same_packet=x['packet']==y['packet']))
    return dict(ground_eligible=comparable,debug_eligible=sum(window is None or x['t'] is not None for x in d),ground_with_candidates=gh,debug_with_candidates=len(dh),candidate_edges=edges,mutually_unique_pairs=unique,examples=pairs)

KEYS={'mid':lambda x:x['mid'],'mid_length':lambda x:(x['mid'],x['size']),'mid_sequence':lambda x:(x['mid'],x['seq']),'full_header':lambda x:(x['mid'],x['flags'],x['seq'],x['size']),'packet_bytes':lambda x:x['packet']}

def inspect(run):
    g,gs=readcap(run/'cosmos_packets.jsonl'); d,ds=readcap(run/'cfs_debug_packets.jsonl'); result=dict(ground=gs,debug=ds,paired=bool(g and d),modes={})
    for mode in ('direct','suffix','contained'):
        gg,gm=candidates(g,mode); dd,dm=candidates(d,mode)
        for arr,meta in ((gg,gm),(dd,dm)):
            meta['signatures']={k:signature(arr,fs) for k,fs in [('mid',('mid',)),('mid_length',('mid','size')),('mid_sequence',('mid','seq')),('full_header',('mid','flags','seq','size')),('full_header_timestamp',('mid','flags','seq','size','timestamp'))]}
        result['modes'][mode]=dict(ground=gm,debug=dm,matching={k:compare(gg,dd,f) for k,f in KEYS.items()} if g and d else None,time_windows={str(w):compare(gg,dd,KEYS['mid_sequence'],w) for w in (0.01,0.1,1.0,5.0)} if g and d else None)
    return result

class Tests(unittest.TestCase):
    def test_parse(self):
        p=struct.pack('>HHH',0x0801,0xc002,3)+b'abcd'; self.assertEqual(parse(p,0)['seq'],2);self.assertIsNone(parse(p[:-1],0));self.assertIsNone(parse(b'\xff'+p[1:],0))
        r=dict(line=1,data=b'\xff\xff'+p,t=1,timestamp='x'); a,m=candidates([r],'suffix');self.assertEqual(a[0]['offset'],2); self.assertEqual(candidates([r],'direct')[1]['eligible_records'],0)
    def test_match(self):
        p=dict(line=1,mid=2049,seq=1,offset=0,packet=b'a',t=1);q=dict(p,line=2,packet=b'b',t=1.05)
        self.assertEqual(compare([p],[q],KEYS['mid_sequence'])['mutually_unique_pairs'],1);self.assertEqual(compare([p],[q],KEYS['packet_bytes'])['candidate_edges'],0);self.assertEqual(compare([p],[q],KEYS['mid_sequence'],.01)['candidate_edges'],0);self.assertEqual(compare([p],[q,dict(q,line=3)],KEYS['mid_sequence'])['mutually_unique_pairs'],0)
    def test_signature(self):
        self.assertEqual(signature([{'a':1},{'a':1},{'a':2},{}],('a',)),dict(eligible=3,distinct=2,singleton_records=1,repeated_records=2))


MANIFEST = {'results/n4t/n4t_20261023T212323Z_20492/cosmos_packets.jsonl': 330030, 'results/n4y/n4y_20261023T213924Z_7735/cfs_debug_packets.jsonl': 0, 'results/n4y/n4y_20261023T213924Z_7735/cosmos_packets.jsonl': 334305, 'results/n4z/n4z_20261023T214549Z_21825/cfs_debug_packets.jsonl': 698029, 'results/n4z/n4z_20261023T214549Z_21825/cosmos_packets.jsonl': 343710, 'results/n4z/n4z_20261023T233638Z_16295/cfs_debug_packets.jsonl': 710740, 'results/n4z/n4z_20261023T233638Z_16295/cosmos_packets.jsonl': 342000, 'results/n4z/n4z_20261023T234941Z_26727/cfs_debug_packets.jsonl': 710497, 'results/n4z/n4z_20261023T234941Z_26727/cosmos_packets.jsonl': 336870, 'results/n4z/n4z_20261024T000310Z_19834/cfs_debug_packets.jsonl': 705793, 'results/n4z/n4z_20261024T000310Z_19834/cosmos_packets.jsonl': 336870, 'results/n4z/n4z_20261024T194847Z_10000/cfs_debug_packets.jsonl': 608807, 'results/n4z/n4z_20261024T194847Z_10000/cosmos_packets.jsonl': 312075, 'results/n4z/n4z_20261024T195430Z_16090/cfs_debug_packets.jsonl': 638252, 'results/n4z/n4z_20261024T195430Z_16090/cosmos_packets.jsonl': 324900, 'results/n4z/n4z_20261024T202220Z_12726/cfs_debug_packets.jsonl': 1223229, 'results/n4z/n4z_20261024T202220Z_12726/cosmos_packets.jsonl': 671175, 'results/n4z/n4z_20261024T202902Z_10334/cfs_debug_packets.jsonl': 1485420, 'results/n4z/n4z_20261024T202902Z_10334/cosmos_packets.jsonl': 847305, 'results/n4z/n4z_20261024T203826Z_13086/cfs_debug_packets.jsonl': 1494345, 'results/n4z/n4z_20261024T203826Z_13086/cosmos_packets.jsonl': 848160, 'results/n4z/n4z_20261024T210921Z_15598/cfs_debug_packets.jsonl': 1492318, 'results/n4z/n4z_20261024T210921Z_15598/cosmos_packets.jsonl': 839610, 'results/n4z/n4z_20261024T212445Z_6128/cfs_debug_packets.jsonl': 664650, 'results/n4z/n4z_20261024T212445Z_6128/cosmos_packets.jsonl': 322335, 'results/n4z/n4z_20261024T212844Z_2030/cfs_debug_packets.jsonl': 1972125, 'results/n4z/n4z_20261024T212844Z_2030/cosmos_packets.jsonl': 1127745, 'results/n4z/n4z_20261024T214442Z_16888/cfs_debug_packets.jsonl': 909892, 'results/n4z/n4z_20261024T214442Z_16888/cosmos_packets.jsonl': 489060, 'results/n4z/n4z_20261024T214856Z_9934/cfs_debug_packets.jsonl': 2258866, 'results/n4z/n4z_20261024T214856Z_9934/cosmos_packets.jsonl': 1314135, 'results/n4z/n4z_20261024T224520Z_20021/cfs_debug_packets.jsonl': 890539, 'results/n4z/n4z_20261024T224520Z_20021/cosmos_packets.jsonl': 481365, 'results/n4z/n4z_20261024T225037Z_7486/cfs_debug_packets.jsonl': 1974087, 'results/n4z/n4z_20261024T225037Z_7486/cosmos_packets.jsonl': 1130310, 'results/n4z/n4z_20261024T232701Z_24385/cfs_debug_packets.jsonl': 2006481, 'results/n4z/n4z_20261024T232701Z_24385/cosmos_packets.jsonl': 1133730, 'results/n4z/n4z_20261024T232950Z_29319/cfs_debug_packets.jsonl': 2264767, 'results/n4z/n4z_20261024T232950Z_29319/cosmos_packets.jsonl': 1312425, 'results/n4z/n4z_20261024T233316Z_12260/cfs_debug_packets.jsonl': 1972416, 'results/n4z/n4z_20261024T233316Z_12260/cosmos_packets.jsonl': 1129455, 'results/n4z/n4z_20261024T233604Z_3204/cfs_debug_packets.jsonl': 2246668, 'results/n4z/n4z_20261024T233604Z_3204/cosmos_packets.jsonl': 1312425, 'results/n4z/n4z_20261024T233930Z_11514/cfs_debug_packets.jsonl': 2287981, 'results/n4z/n4z_20261024T233930Z_11514/cosmos_packets.jsonl': 1316700, 'results/n4z/n4z_20261024T234257Z_7483/cfs_debug_packets.jsonl': 1997035, 'results/n4z/n4z_20261024T234257Z_7483/cosmos_packets.jsonl': 1134585, 'results/n4z/n4z_20261024T234546Z_30662/cfs_debug_packets.jsonl': 1951814, 'results/n4z/n4z_20261024T234546Z_30662/cosmos_packets.jsonl': 1131165, 'results/n4z/n4z_20261024T234834Z_25427/cfs_debug_packets.jsonl': 2290796, 'results/n4z/n4z_20261024T234834Z_25427/cosmos_packets.jsonl': 1316700, 'results/n4z/n4z_20261025T114814Z_8007/cfs_debug_packets.jsonl': 682320, 'results/n4z/n4z_20261025T114814Z_8007/cosmos_packets.jsonl': 327465, 'results/n4z/n4z_20261025T120639Z_13007/cfs_debug_packets.jsonl': 654743, 'results/n4z/n4z_20261025T120639Z_13007/cosmos_packets.jsonl': 326610, 'results/n4z/n4z_20261025T203844Z_19125/cfs_debug_packets.jsonl': 683319, 'results/n4z/n4z_20261025T203844Z_19125/cosmos_packets.jsonl': 324045, 'results/n4z/n4z_20261025T210019Z_22983/cfs_debug_packets.jsonl': 635114, 'results/n4z/n4z_20261025T210019Z_22983/cosmos_packets.jsonl': 326610, 'results/n4z/n4z_20261026T163212Z_3252/cfs_debug_packets.jsonl': 613879, 'results/n4z/n4z_20261026T163212Z_3252/cosmos_packets.jsonl': 309510, 'results/n5b/n5b_20261023T221632Z_32201/cfs_debug_packets.jsonl': 724976, 'results/n5b/n5b_20261023T221632Z_32201/cosmos_packets.jsonl': 339435, 'results/n4z/n4z_20261024T210921Z_15598/crypto_ground_6011.jsonl': 336012, 'results/n4z/n4z_20261024T212445Z_6128/crypto_ground_6011.jsonl': 0, 'results/n4z/n4z_20261024T212844Z_2030/crypto_ground_6011.jsonl': 448048, 'results/n4z/n4z_20261024T214442Z_16888/crypto_ground_6011.jsonl': 108606, 'results/n4z/n4z_20261024T214856Z_9934/crypto_ground_6011.jsonl': 649464, 'results/n4z/n4z_20261024T224520Z_20021/crypto_ground_6011.jsonl': 103254, 'results/n4z/n4z_20261024T225037Z_7486/crypto_ground_6011.jsonl': 451227, 'results/n4z/n4z_20261024T232701Z_24385/crypto_ground_6011.jsonl': 449214, 'results/n4z/n4z_20261024T232950Z_29319/crypto_ground_6011.jsonl': 651630, 'results/n4z/n4z_20261024T233316Z_12260/crypto_ground_6011.jsonl': 448537, 'results/n4z/n4z_20261024T233604Z_3204/crypto_ground_6011.jsonl': 645989, 'results/n4z/n4z_20261024T233930Z_11514/crypto_ground_6011.jsonl': 654401, 'results/n4z/n4z_20261024T234257Z_7483/crypto_ground_6011.jsonl': 452868, 'results/n4z/n4z_20261024T234546Z_30662/crypto_ground_6011.jsonl': 448738, 'results/n4z/n4z_20261024T234834Z_25427/crypto_ground_6011.jsonl': 651851}

CHANNELS = ('cosmos_packets.jsonl','cfs_debug_packets.jsonl','crypto_ground_6011.jsonl')
MODES = ('direct','suffix','contained','direct_telemetry')
FIELDS = [('mid',('mid',)),('mid_length',('mid','size')),('mid_sequence',('mid','seq')),('full_header',('mid','flags','seq','size')),('full_header_timestamp',('mid','flags','seq','size','timestamp'))]

def analyze_channel(path):
    rows,meta=readcap(path)
    meta['timestamps_parseable']=sum(r['t'] is not None for r in rows)
    meta['byte_length_histogram']=dict(C.Counter(len(r['data']) for r in rows))
    meta['raw_signature']=signature(rows,('data',))
    meta['modes']={}; parsed={}
    for mode in MODES:
        arr,m=candidates(rows,'direct' if mode=='direct_telemetry' else mode,require_secondary=mode!='direct_telemetry')
        m['signatures']={k:signature(arr,fs) for k,fs in FIELDS}
        m['apid_histogram']=dict(C.Counter(x['apid'] for x in arr))
        m['timestamps_parseable']=sum(x['t'] is not None for x in arr)
        meta['modes'][mode]=m; parsed[mode]=arr
    return meta,parsed

def pair_modes(g,d):
    result={}
    keys=dict(KEYS,apid_sequence=lambda x:(x['apid'],x['seq']))
    for gm,dm in [('direct','direct'),('suffix','direct'),('contained','direct'),('direct_telemetry','direct_telemetry'),('suffix','suffix'),('contained','contained')]:
        gg,dd=g[gm],d[dm]
        result[gm+'__'+dm]=dict(matching={k:compare(gg,dd,f) for k,f in keys.items()},time_windows={str(w):compare(gg,dd,keys['apid_sequence'],w) for w in (.01,.1,1.,5.)})
        # multiset intersection is not a unique pairing count
        result[gm+'__'+dm]['multiset_overlap']={k:sum((C.Counter(f(x) for x in gg)&C.Counter(f(x) for x in dd)).values()) for k,f in keys.items()}
    return result

class ExtendedTests(unittest.TestCase):
    def test_profiles(self):
        b=struct.pack('>HHH',1,0xc003,0)+b'x'
        self.assertIsNone(parse(b,0));self.assertEqual(parse(b,0,False)['seq'],3)
    def test_cross_modes(self):
        b=struct.pack('>HHH',0x0801,0xc003,0)+b'x'
        g=dict(data=b'\xff\xff'+b,line=1,t=1,timestamp='x');d=dict(data=b,line=2,t=1,timestamp='x')
        gg={m:candidates([g],'direct' if m=='direct_telemetry' else m,require_secondary=m!='direct_telemetry')[0] for m in MODES}
        dd={m:candidates([d],'direct' if m=='direct_telemetry' else m,require_secondary=m!='direct_telemetry')[0] for m in MODES}
        self.assertEqual(pair_modes(gg,dd)['suffix__direct']['matching']['packet_bytes']['mutually_unique_pairs'],1)
    def test_explicit_inventory(self):
        self.assertEqual(sum(p.endswith('/cosmos_packets.jsonl') for p in MANIFEST),32)
        self.assertEqual(sum(p.endswith('/cfs_debug_packets.jsonl') and n>0 for p,n in MANIFEST.items()),30)

def main():
    a=argparse.ArgumentParser();a.add_argument('--root',default='.');a.add_argument('--out',default='results/c3_audit_v2');a.add_argument('--test-only',action='store_true');args=a.parse_args()
    suite=unittest.TestSuite([unittest.defaultTestLoader.loadTestsFromTestCase(t) for t in (Tests,ExtendedTests)])
    if not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful():raise SystemExit(1)
    if args.test_only:return
    root=pathlib.Path(args.root).resolve();out=root/args.out
    inventory=[]
    for rel,n in sorted(MANIFEST.items()):
        p=root/rel;exists=p.is_file();size=p.stat().st_size if exists else None
        inventory.append(dict(path=rel,expected_bytes=n,actual_bytes=size,status='matched' if size==n else 'missing' if not exists else 'size_changed'))
    dirs=sorted({str(pathlib.PurePosixPath(p).parent) for p in MANIFEST})
    runs=[];locals_=[];totals={c:dict(files=0,nonempty_files=0,records=0,rejected=0,paired_with_debug=0) for c in CHANNELS}
    for rel in dirs:
        base=root/rel; r=dict(run=rel,channels={},comparisons={}); parsed={}
        for c in CHANNELS:
            m,arr=analyze_channel(base/c);r['channels'][c]=m;parsed[c]=arr
            t=totals[c];t['files']+=int(m['exists']);t['nonempty_files']+=int(m['records']>0);t['records']+=m['records'];t['rejected']+=m['rejected']
        for c in (CHANNELS[0],CHANNELS[2]):
            if r['channels'][c]['records'] and r['channels'][CHANNELS[1]]['records']:
                totals[c]['paired_with_debug']+=1;r['comparisons'][c]=pair_modes(parsed[c],parsed[CHANNELS[1]])
        lp=base/'cfs.log'
        if lp.is_file():
            v=local(lp)
            if v:
                v['path']=lp.relative_to(root).as_posix();locals_.append(v)
        r['canonical_log_exists']=lp.is_file();runs.append(r)
        print('AUDITED',rel,flush=True)
    report=dict(source_sha256=sha(pathlib.Path(__file__).read_bytes()),inventory=inventory,inventory_status=dict(C.Counter(x['status'] for x in inventory)),totals=totals,local_witnesses=locals_,local_attempts=sum(x['attempts'] for x in locals_),runs=runs,parameters=dict(max_offset=48,profiles='direct/suffix/contained: v0 telemetry secondary header required; direct_telemetry: v0 telemetry exact declared length, secondary header optional (N5J)',time_windows_seconds=[.01,.1,1.,5.]),limitations=['Explicit manifest from PowerShell inventory; radio files not analyzed.','Structural candidates are not independently validated framing; contained offsets may be spurious.','Only uniquely parsed records enter comparisons.','Different ground channels are reported separately; no pooling.','No synchronized clocks or authenticated event truth assumed.','Multiset overlap and mutually unique candidate pairs do not prove delivery.','Canonical logs only; container snapshots not pooled.'])
    out.mkdir(parents=True,exist_ok=True);(out/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({k:report[k] for k in ('inventory_status','totals','local_attempts','source_sha256')},indent=2));print('REPORT',out/'report.json')
if __name__=='__main__':main()
