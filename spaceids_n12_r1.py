#!/usr/bin/env python3
"""N12-R1: paired synthetic reconstruction extension; Python 3.10+, standard library.
No simulator runs, no changes to original N12. Missing observations are None.
"""
import argparse, csv, hashlib, itertools, json, pathlib, random, statistics, sys, unittest
from collections import defaultdict

SEEDS = tuple(range(42017,42023))
# One-axis controls around (5,7,1), plus larger joint configurations.
CONFIGS = ((3,5,0),(3,5,1),(3,5,2),(5,7,0),(5,7,1),(5,7,2),(5,7,3),
           (3,7,1),(8,7,1),(12,7,1),(5,5,1),(5,11,1),(5,15,1),
           (8,11,2),(12,15,3))
FAMILIES=('chain','fork','exclusive')
SCENARIOS=('clean','full_flip','suppression','sparse_clean','partial_25','partial_50','partial_75','over_budget')

def histories(m,family):
    # root followed by two disjoint ordered branches; exclusive permits at most one active branch.
    if family=='chain': return tuple((1,)*a+(0,)*(m-a) for a in range(m+1))
    l=(m-1)//2; r=m-1-l
    return ((0,)*m,)+tuple((1,)+(1,)*a+(0,)*(l-a)+(1,)*z+(0,)*(r-z)
        for a in range(l+1) for z in range(r+1) if family=='fork' or not (a and z))

def masks(obs):
    return tuple(tuple(sum(1<<j for j,x in enumerate(row) if x is not None and x!=v) for v in (0,1)) for row in obs)

def solve(obs,H,b):
    M=masks(obs); J={}; E=set()
    for h in H:
        union=0; largest=0
        for row,v in zip(M,h):
            x=row[v]; union |= x; largest=max(largest,x.bit_count())
        if largest<=b: E.add(h)
        if union.bit_count()<=b: J[h]=tuple(j for j in range(len(obs[0])) if union & (1<<j))
    return J,E

def oracle(obs,H,b):
    # Explicit removal of exactly b domains suffices for an at-most-b budget.
    k=len(obs[0]); out=set()
    for bad in itertools.combinations(range(k),b):
        bad=set(bad); allowed=[]
        for row in obs:
            vals={x for j,x in enumerate(row) if j not in bad and x is not None}
            if len(vals)>1: break
            allowed.append(next(iter(vals)) if vals else None)
        else:
            out.update(h for h in H if all(x is None or x==v for x,v in zip(allowed,h)))
    return out

def generate(rng,t,k,b,scenario):
    m=len(t); p={'sparse_clean':.30,'partial_25':.25,'partial_50':.50,'partial_75':.75}.get(scenario,1.)
    nbad= min(k,b+2) if scenario=='over_budget' else b if scenario in ('full_flip','suppression','partial_25','partial_50','partial_75') else 0
    bad=set(rng.sample(range(k),nbad))
    obs=[[None if rng.random()>=p or (scenario=='suppression' and j in bad) else (1-v if j in bad else v) for j in range(k)] for v in t]
    return obs,sorted(bad)

def status(F,t):
    return 'inconsistent' if not F else 'ambiguous' if len(F)>1 else 'correct' if t in F else 'wrong'

def run(out,cases):
    out.mkdir(parents=True,exist_ok=True); rows=[]; checks=0
    rawpath=out/'cases.jsonl'
    with rawpath.open('w',encoding='utf-8',newline='\n') as raw:
        for m,k,b in CONFIGS:
            for family in FAMILIES:
                H=histories(m,family)
                for seed in SEEDS:
                    for scenario in SCENARIOS:
                        rng=random.Random(f'N12-R1/{seed}/{m}/{k}/{b}/{family}/{scenario}')
                        counts=defaultdict(int)
                        for i in range(cases):
                            t=rng.choice(H); obs,bad=generate(rng,t,k,b,scenario); J,E=solve(obs,H,b)
                            assert J.keys()<=E
                            if scenario!='over_budget': assert t in J
                            # Deterministic sample per seed/configuration/scenario, all configurations.
                            if i==0:
                                assert set(J)==oracle(obs,H,b); checks+=1
                            js,es=status(J,t),status(E,t)
                            counts['joint_'+js]+=1; counts['eventwise_'+es]+=1
                            counts['gain']+=js=='correct' and es!='correct'
                            counts['strict_reduction']+=len(J)<len(E)
                            counts['excluded_candidates']+=len(E)-len(J)
                            counts['true_feasible']+=t in J
                            raw.write(json.dumps(dict(m=m,k=k,b=b,family=family,seed=seed,scenario=scenario,case=i,truth=t,obs=obs,selected_domains=bad,joint=[list(h) for h in J],eventwise=sorted(E),certificates=[J[h] for h in J]),separators=(',',':'))+'\n')
                        row=dict(m=m,k=k,b=b,family=family,histories=len(H),seed=seed,scenario=scenario,cases=cases)
                        row.update({f'{method}_{s}':counts[f'{method}_{s}'] for method in ('joint','eventwise') for s in ('correct','wrong','ambiguous','inconsistent')})
                        row.update({x:counts[x] for x in ('gain','strict_reduction','excluded_candidates','true_feasible')}); rows.append(row)
    def write_csv(name,data):
        with (out/name).open('w',newline='',encoding='utf-8') as f:
            w=csv.DictWriter(f,fieldnames=list(data[0]));w.writeheader();w.writerows(data)
    write_csv('per_seed.csv',rows)
    groups=defaultdict(list)
    for row in rows: groups[tuple(row[x] for x in ('m','k','b','family','histories','scenario'))].append(row)
    summary=[]
    for key,rs in groups.items():
        d=dict(zip(('m','k','b','family','histories','scenario'),key));d['n']=sum(r['cases'] for r in rs)
        for field in ('joint_correct','eventwise_correct','joint_wrong','eventwise_wrong','joint_ambiguous','eventwise_ambiguous','joint_inconsistent','eventwise_inconsistent','gain','strict_reduction','excluded_candidates','true_feasible'):
            d[field]=sum(r[field] for r in rs)
        gains=[100*(r['joint_correct']-r['eventwise_correct'])/r['cases'] for r in rs]
        d['gain_mean_pp']=statistics.mean(gains);d['gain_sd_pp']=statistics.stdev(gains);summary.append(d)
    write_csv('summary.csv',summary)
    totals={x:sum(r[x] for r in rows) for x in ('cases','joint_correct','eventwise_correct','joint_wrong','eventwise_wrong','gain','strict_reduction')}
    within=[r for r in rows if r['scenario']!='over_budget']; totals['within_budget']={x:sum(r[x] for r in within) for x in ('cases','joint_correct','eventwise_correct','joint_wrong','eventwise_wrong','gain','strict_reduction')}
    report=dict(configurations=CONFIGS,families=FAMILIES,seeds=SEEDS,scenarios=SCENARIOS,cases_per_cell_seed=cases,oracle_checks=checks,totals=totals,python=sys.version,source_sha256=hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest())
    (out/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8');print(json.dumps(report,indent=2))

class Tests(unittest.TestCase):
    def test_exhaustive(self):
        for raw in itertools.product((None,0,1),repeat=6):
            obs=[raw[:2],raw[2:4],raw[4:]]
            for family in FAMILIES:
                H=histories(3,family)
                for b in (0,1,2):
                    J,E=solve(obs,H,b);self.assertEqual(set(J),oracle(obs,H,b));self.assertLessEqual(J.keys(),E)
                    if b==0:self.assertEqual(set(J),E)
    def test_strict(self):
        H=histories(3,'chain');obs=[[1,0,None],[None,1,0],[None,None,0]]
        J,E=solve(obs,H,1);self.assertLess(len(J),len(E))
    def test_original_parity(self):
        try: import spaceids_n12_cross_event as old
        except ImportError: self.skipTest('Original N12 not on Python path')
        rng=random.Random(42)
        for _ in range(100):
            obs=[[rng.choice((None,0,1)) for _ in range(5)] for _ in range(3)]
            J,E=solve(obs,histories(3,'chain'),1); encode=lambda h: ''.join(map(str,h))
            self.assertEqual({encode(h):list(v) for h,v in J.items()},old.feasible_joint(obs,1));self.assertEqual({encode(h) for h in E},old.eventwise(obs,1))

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=pathlib.Path,default=pathlib.Path('results/n12_r1'));p.add_argument('--cases',type=int,default=100);p.add_argument('--test-only',action='store_true');a=p.parse_args()
    if a.cases<1:p.error('--cases must be positive')
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    if not result.wasSuccessful():sys.exit(2)
    if not a.test_only:run(a.out,a.cases)
