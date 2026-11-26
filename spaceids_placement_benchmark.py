#!/usr/bin/env python3
"""Reproducible binary ILP and strengthened greedy witness-placement benchmark.
Run at project root; never overwrites historical artifacts. Python >=3.10.
"""
import argparse, collections, hashlib, importlib.util, itertools, json, os, pathlib, platform, random, statistics, subprocess, sys, time
os.environ['OPENBLAS_NUM_THREADS']='1'
os.environ['OMP_NUM_THREADS']='1'
os.environ['MKL_NUM_THREADS']='1'
import numpy as np
import scipy
from scipy.optimize import milp, Bounds, LinearConstraint
from scipy.sparse import csc_matrix
import psutil

FAMILIES=('chain','fork','exclusive')
CONFIGS=sorted({(12,n,1,f) for n in (20,50,100,200,500) for f in FAMILIES} | {(m,100,1,f) for m in (5,12,20,32) for f in FAMILIES} | {(12,100,b,f) for b in range(4) for f in FAMILIES})
SEED=42017

def histories(m,f):
    if f=='chain': return [tuple([1]*i+[0]*(m-i)) for i in range(m+1)]
    l=(m-1)//2; r=m-1-l
    return [(0,)*m]+[(1,)+(1,)*i+(0,)*(l-i)+(1,)*j+(0,)*(r-j) for i in range(l+1) for j in range(r+1) if f!='exclusive' or not(i and j)]

def original(root):
    p=root/'spaceids_n13_witness_placement.py'
    if not p.is_file(): raise RuntimeError(f'Original placement code missing: {p}')
    spec=importlib.util.spec_from_file_location('original_placement',p); mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    return mod,p

def make_case(m,n,b,f,i):
    rng=random.Random(f'placement/{SEED}/{m}/{n}/{b}/{f}/{i}')
    # Guarantee feasibility without cheap universal witnesses: plant r distinct
    # single-milestone domains per milestone only if needed, replacing random
    # domains would alter distribution. Instead rejection-sample the whole case.
    # At n=20,m=12,b=1, p=.35 gives feasible instances with reasonable probability.
    r=2*b+1
    for attempt in range(1,10001):
        masks=[]; costs=[]
        for _ in range(n):
            mask=0
            while not mask:
                mask=sum((1<<j) for j in range(m) if rng.random()<.35)
            masks.append(mask); costs.append(rng.randint(1,9))
        if all(sum(bool(mask&(1<<j)) for mask in masks)>=r for j in range(m)):
            return dict(id=f'{f}-{m}-{n}-{b}-{i}',group='scale',m=m,n=n,b=b,family=f,replicate=i,history=histories(m,f),masks=masks,costs=costs,generation_attempts=attempt)
    raise RuntimeError('Feasible instance generation exhausted')

def matrix(case):
    h=case['history']; diffs=[sum((1<<j) for j,(a,b) in enumerate(zip(x,y)) if a!=b) for x,y in itertools.combinations(h,2)]
    d=np.asarray(diffs,dtype=np.uint64); masks=np.asarray(case['masks'],dtype=np.uint64)
    return (d[:,None]&masks[None,:])!=0,diffs

def verify(case,selected):
    if selected is None: return None
    if len(set(selected))!=len(selected) or any(not 0<=j<case['n'] for j in selected): raise RuntimeError('Invalid selected domain indices')
    # Independently calculate actual observation-vector disagreements, not A @ x.
    h=case['history']; masks=case['masks']; counts=[]
    for a,b in itertools.combinations(h,2):
        diff=sum(1<<j for j in range(case['m']) if a[j]!=b[j])
        counts.append(sum(bool(masks[s]&diff) for s in selected))
    minimum=min(counts)
    if minimum<2*case['b']+1: raise RuntimeError('Separation violation')
    return dict(cost=sum(case['costs'][s] for s in selected),min_separation=minimum,selected=selected,selected_count=len(selected))

def greedy(A,c,r):
    chosen=[]; counts=np.zeros(A.shape[0],dtype=np.int32)
    while np.any(counts<r):
        gains=A[counts<r].sum(axis=0); gains[chosen]=0
        ranked=[(int(gains[i])/int(c[i]),int(gains[i]),-int(c[i]),-i,i) for i in range(len(c)) if gains[i]]
        if not ranked: return None
        j=max(ranked)[-1]; chosen.append(j); counts+=A[:,j]
    for j in sorted(chosen,key=lambda i:(-c[i],i)):
        if np.all(counts-A[:,j]>=r): counts-=A[:,j]; chosen.remove(j)
    return sorted(chosen)

def ilp(A,diffs,c,r,limit):
    # All families have singleton differences. More generally discard any
    # difference mask containing another difference mask: its row dominates.
    first={}
    for i,d in enumerate(diffs): first.setdefault(d,i)
    minimal=[]
    for d in sorted(first,key=lambda x:(x.bit_count(),x)):
        if not any(d&v==v for v in minimal): minimal.append(d)
    reduced=A[[first[d] for d in minimal]]
    res=milp(c=np.asarray(c,dtype=float),integrality=np.ones(len(c)),bounds=Bounds(0,1),constraints=LinearConstraint(csc_matrix(reduced.astype(float)),r,np.inf),options={'time_limit':limit,'mip_rel_gap':0.0})
    selected=None
    if res.x is not None:
        x=np.rint(res.x)
        if np.max(abs(res.x-x))>1e-5 or np.any((x!=0)&(x!=1)): raise RuntimeError('Nonbinary incumbent')
        selected=np.flatnonzero(x).tolist()
        if not np.isclose(sum(c[i] for i in selected),res.fun,atol=1e-5,rtol=0): raise RuntimeError('Objective discrepancy')
    def finite(v): return float(v) if v is not None and np.isfinite(v) else None
    return selected,dict(status=int(res.status),message=str(res.message),lower_bound=finite(getattr(res,'mip_dual_bound',None)),solver_gap=finite(getattr(res,'mip_gap',None)),nodes=finite(getattr(res,'mip_node_count',None)),reduced_constraints=len(minimal))

def peak_mib():
    if os.name=='nt': return psutil.Process().memory_info().peak_wset/2**20
    import resource
    v=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return v/(2**20 if sys.platform=='darwin' else 1024)

def worker(case,method,limit,root):
    start=time.perf_counter(); A,diffs=matrix(case); c=np.array(case['costs']); r=2*case['b']+1; meta={}
    if method=='ilp': sel,meta=ilp(A,diffs,c,r,limit)
    elif method=='greedy': sel=greedy(A,c,r)
    elif method=='exhaustive':
        mod,_=original(root); ex,nodes=mod.exact([dict(mask=m,cost=int(v)) for m,v in zip(case['masks'],c)],case['b']); sel=list(ex['selected']) if ex else None; meta={'enumerated_subsets':nodes}
    else: raise ValueError(method)
    elapsed=time.perf_counter()-start; memory=peak_mib()
    result=verify(case,sel)
    feasible=bool(np.all(A.sum(axis=1)>=r))
    if method=='ilp':
        if meta['status']==0:
            if result is None or meta['solver_gap'] is None or meta['solver_gap']>1e-8 or meta['lower_bound'] is None or abs(meta['lower_bound']-result['cost'])>1e-5: raise RuntimeError('Optimality certificate missing')
        elif meta['status']==2:
            if feasible or result is not None: raise RuntimeError('Incorrect infeasibility status')
        elif meta['status']!=1: raise RuntimeError(f'Unexpected ILP status: {meta}')
    elif (result is not None)!=feasible: raise RuntimeError('Unexpected feasibility outcome')
    return dict(method=method,wall_seconds=elapsed,peak_process_mib=memory,full_constraints=len(diffs),instance_feasible=feasible,solution=result,**meta)

def tests(root):
    mod,_=original(root); rng=random.Random(42017)
    for i in range(12):
        ss=mod.make_instance(rng,11); case=dict(m=3,n=11,b=1,history=histories(3,'chain'),masks=[s['mask'] for s in ss],costs=[s['cost'] for s in ss]); A,d=matrix(case)
        assert greedy(A,np.array(case['costs']),3)==list(mod.greedy(ss,1)['selected'])
        ex,_=mod.exact(ss,1); sol,meta=ilp(A,d,case['costs'],3,30); assert meta['status']==0 and verify(case,sol)['cost']==ex['cost']
    for f in FAMILIES:
        case=make_case(12,20,1,f,0); A,d=matrix(case); assert len(set(d))>=12 and all(1<<j in d for j in range(12)); assert len(set(case['history']))==len(case['history'])
        sol,meta=ilp(A,d,case['costs'],3,30); assert meta['status']==0; verify(case,sol)
    case=dict(m=3,n=3,b=1,history=histories(3,'chain'),masks=[1,1,1],costs=[1,1,1]); A,d=matrix(case); assert greedy(A,np.array(case['costs']),3) is None; assert ilp(A,d,case['costs'],3,30)[1]['status']==2
    print('PASS: 12 original parity cases, 3 history-family cases, infeasibility control',flush=True)

def main():
    p=argparse.ArgumentParser(); p.add_argument('--root',type=pathlib.Path,default=pathlib.Path.cwd()); p.add_argument('--out',type=pathlib.Path,default=pathlib.Path('results/placement_ilp')); p.add_argument('--test-only',action='store_true'); p.add_argument('--smoke',action='store_true'); p.add_argument('--limit',type=float,default=60); p.add_argument('--worker',choices=['ilp','greedy','exhaustive']); a=p.parse_args(); root=a.root.resolve()
    if a.worker: print(json.dumps(worker(json.load(sys.stdin),a.worker,a.limit,root),allow_nan=False)); return
    if a.limit<=0: p.error('positive limit required')
    tests(root)
    if a.test_only: return
    out=a.out.resolve(); out.mkdir(parents=True,exist_ok=False)
    mod,source=original(root); rng=random.Random(SEED); cases=[]
    for i in range(3 if a.smoke else 100):
        ss=mod.make_instance(rng,11); cases.append(dict(id=f'reference-{i}',group='reference',m=3,n=11,b=1,family='chain',replicate=i,history=histories(3,'chain'),masks=[s['mask'] for s in ss],costs=[s['cost'] for s in ss]))
    for m,n,b,f in ([(12,20,1,'fork'),(32,100,1,'fork'),(12,500,3,'chain')] if a.smoke else CONFIGS):
        for i in range(1 if a.smoke else 10): cases.append(make_case(m,n,b,f,i))
    for f in FAMILIES:
        cases.append(dict(id=f'infeasible-{f}',group='control',m=5,n=11,b=1,family=f,replicate=0,history=histories(5,f),masks=[15]*11,costs=[1]*11))
    cases.append(dict(id='feasible-boundary',group='control',m=3,n=3,b=1,family='chain',replicate=0,history=histories(3,'chain'),masks=[7]*3,costs=[1,2,3]))
    (out/'instances.json').write_text(json.dumps(cases,indent=2),encoding='utf-8')
    rows=[]; script=pathlib.Path(__file__).resolve()
    with (out/'cases.jsonl').open('w',encoding='utf-8') as fp:
        for i,case in enumerate(cases):
            methods=['ilp','greedy']+(['exhaustive'] if case['group']=='reference' else [])
            results={}
            for method in methods:
                proc=subprocess.run([sys.executable,str(script),'--root',str(root),'--worker',method,'--limit',str(a.limit)],input=json.dumps(case),text=True,capture_output=True,timeout=a.limit+180,check=True)
                results[method]=json.loads(proc.stdout)
            opt=results['ilp']; gr=results['greedy']; ex=results.get('exhaustive'); gap=None
            if opt['status']==0:
                assert gr['solution']['cost']>=opt['solution']['cost']; gap=100*(gr['solution']['cost']/opt['solution']['cost']-1)
            if ex:
                assert opt['status']==0 and ex['solution']['cost']==opt['solution']['cost']
            row=dict(id=case['id'],group=case['group'],m=case['m'],n=case['n'],b=case['b'],family=case['family'],history_count=len(case['history']),results=results,greedy_gap_pct=gap)
            rows.append(row); fp.write(json.dumps(row,allow_nan=False)+'\n'); fp.flush(); print(f'{i+1}/{len(cases)} {case["id"]} ILP status={opt["status"]} gap={gap}',flush=True)
    ref=[r for r in rows if r['group']=='reference']; refstats=dict(exact_cost_sum=sum(r['results']['exhaustive']['solution']['cost'] for r in ref),greedy_cost_sum=sum(r['results']['greedy']['solution']['cost'] for r in ref),strict=sum(r['greedy_gap_pct']>0 for r in ref))
    if not a.smoke: assert refstats==dict(exact_cost_sum=1338,greedy_cost_sum=1379,strict=23),refstats
    groups=collections.defaultdict(list)
    for r in rows: groups[(r['group'],r['m'],r['n'],r['b'],r['family'])].append(r)
    summary=[]
    for key,rs in groups.items():
        d=dict(zip(('group','m','n','b','family'),key)); d['instances']=len(rs); d['history_count']=rs[0]['history_count']; d['optimal']=sum(r['results']['ilp']['status']==0 for r in rs); d['infeasible']=sum(r['results']['ilp']['status']==2 for r in rs); d['time_limited']=sum(r['results']['ilp']['status']==1 for r in rs)
        gaps=[r['greedy_gap_pct'] for r in rs if r['greedy_gap_pct'] is not None]; d['mean_greedy_gap_pct']=statistics.mean(gaps) if gaps else None; d['max_greedy_gap_pct']=max(gaps) if gaps else None
        for method in rs[0]['results']:
            vals=[r['results'][method] for r in rs]; times=[v['wall_seconds'] for v in vals]; costs=[v['solution']['cost'] for v in vals if v['solution']]; d[method]=dict(median_seconds=statistics.median(times),p95_seconds=float(np.percentile(times,95)),max_peak_mib=max(v['peak_process_mib'] for v in vals),median_peak_mib=statistics.median(v['peak_process_mib'] for v in vals),mean_cost=statistics.mean(costs) if costs else None)
        summary.append(d)
    sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
    report=dict(status='COMPLETE',smoke=a.smoke,seed=SEED,instances=len(rows),scale_configurations=len(CONFIGS),time_limit_seconds=a.limit,environment=dict(python=sys.version,scipy=scipy.__version__,numpy=np.__version__,psutil=psutil.__version__,platform=platform.platform(),processor=platform.processor(),logical_cpus=os.cpu_count(),ram_bytes=psutil.virtual_memory().total),original_source_sha256=sha(source),script_sha256=sha(script),instances_sha256=sha(out/'instances.json'),cases_sha256=sha(out/'cases.jsonl'),reference=refstats,summary=summary,measurement='Fresh subprocess per method; wall time includes full matrix construction, method preprocessing and solve, excludes imports/startup and independent verification; peak process RSS/working set includes imports and matrix. BLAS environment threads limited to one; HiGHS native thread count not explicitly controlled.',reduction='ILP eliminates duplicate difference masks and superset masks; greedy retains all original history-pair constraints for marginal gain. Every returned solution checked against every original history pair.')
    (out/'report.json').write_text(json.dumps(report,indent=2,allow_nan=False),encoding='utf-8'); print('REPORT',out/'report.json')
if __name__=='__main__': main()
