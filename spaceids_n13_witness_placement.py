#!/usr/bin/env python3
"""SpaceIDS N13: exact minimum-cost compromise-resilient witness placement.
Research prototype. Uses synthetic independent observation domains; no satellite deployment claims.
For every distinct causal histories, distinguish in >=2b+1 domains (arbitrary Byzantine faults).
"""
import argparse, itertools, json, pathlib, random, statistics, unittest, hashlib
HIST=((0,0,0),(1,0,0),(1,1,0),(1,1,1))
PAIRS=tuple(itertools.combinations(range(len(HIST)),2))

def coverage(mask):
    return tuple(int(any((mask>>k)&1 and HIST[a][k]!=HIST[b][k] for k in range(3))) for a,b in PAIRS)

def counts(chosen, sensors):
    return tuple(sum(coverage(sensors[i]['mask'])[p] for i in chosen) for p in range(len(PAIRS)))

def sufficient(chosen,sensors,b):
    return min(counts(chosen,sensors))>=2*b+1

def exact(sensors,b):
    n=len(sensors); best=None; nodes=0
    # Exhaustive global optimum, deterministic tie breaking, acceptable for n<=17
    for bitmap in range(1<<n):
        nodes+=1
        selected=tuple(i for i in range(n) if (bitmap>>i)&1)
        cost=sum(sensors[i]['cost'] for i in selected)
        if best is not None and cost>=best['cost']: continue
        if sufficient(selected,sensors,b):
            best={'selected':selected,'cost':cost,'counts':counts(selected,sensors)}
    return best,nodes

def greedy(sensors,b):
    n=len(sensors); chosen=[]; required=2*b+1; cov=[coverage(s['mask']) for s in sensors]
    while True:
        cs=counts(chosen,sensors)
        if min(cs)>=required: break
        ranked=[]
        for i in range(n):
            if i in chosen:continue
            gain=sum(min(required,cs[p]+cov[i][p])-min(required,cs[p]) for p in range(len(PAIRS)))
            if gain:ranked.append((gain/sensors[i]['cost'],gain,-sensors[i]['cost'],-i,i))
        if not ranked:return None
        chosen.append(max(ranked)[-1])
    # Cost-aware backward deletion, fair strengthened baseline
    for i in sorted(chosen,key=lambda x:(-sensors[x]['cost'],x)):
        cand=[x for x in chosen if x!=i]
        if sufficient(cand,sensors,b):chosen=cand
    return {'selected':tuple(sorted(chosen)),'cost':sum(sensors[i]['cost'] for i in chosen),'counts':counts(chosen,sensors)}

def make_instance(rng,n):
    # Domain-level sensors see a subset of stages; no invented real-spacecraft sensors.
    # Ensure feasibility using 3 full-coverage monitors, then sample masks and costs.
    arr=[{'mask':7,'cost':rng.randint(3,9)} for _ in range(3)]
    arr += [{'mask':rng.randint(1,7),'cost':rng.randint(1,9)} for _ in range(n-3)]
    rng.shuffle(arr)
    for i,s in enumerate(arr):s['id']=f'domain_{i:02d}'
    return arr

class Tests(unittest.TestCase):
    def test_cover_distinguishes(self):
        self.assertEqual(coverage(7),(1,1,1,1,1,1))
        self.assertEqual(coverage(1),(1,1,1,0,0,0))
        self.assertEqual(coverage(2),(0,1,1,1,1,0))
    def test_small_brute_independent(self):
        for n in range(3,7):
            for masks in itertools.product((1,3,7),repeat=n):
                sensors=[{'mask':v,'cost':1+(i%3)} for i,v in enumerate(masks)]
                opt,_=exact(sensors,1)
                brute=[]
                for r in range(n+1):
                    for sel in itertools.combinations(range(n),r):
                        if all(sum(any((sensors[j]['mask']>>k)&1 and HIST[a][k]!=HIST[c][k] for k in range(3)) for j in sel)>=3 for a,c in PAIRS):
                            brute.append(sum(sensors[j]['cost'] for j in sel))
                self.assertEqual(opt['cost'] if opt else None,min(brute) if brute else None)
    def test_greedy_valid_and_not_better(self):
        rng=random.Random(21)
        for _ in range(100):
            ss=make_instance(rng,9); ex,_=exact(ss,1); gr=greedy(ss,1)
            self.assertTrue(sufficient(ex['selected'],ss,1))
            self.assertTrue(sufficient(gr['selected'],ss,1))
            self.assertLessEqual(ex['cost'],gr['cost'])
    def test_corruption_nonambiguity(self):
        # Arbitrary one-domain changes cannot turn one history's observation vector
        # into that of another when >=3 domains disagree between histories.
        ss=[{'mask':7,'cost':1} for _ in range(3)]
        for a,c in PAIRS:
            x=[tuple(HIST[a][k] for k in range(3)) for _ in ss]
            y=[tuple(HIST[c][k] for k in range(3)) for _ in ss]
            for i in range(3):
                for j in range(3):
                    xx=list(x); yy=list(y); xx[i]=y[i]; yy[j]=x[j]
                    self.assertNotEqual(xx,yy)

def main():
    p=argparse.ArgumentParser();p.add_argument('--root',required=True);p.add_argument('--cases',type=int,default=100);p.add_argument('--domains',type=int,default=11);p.add_argument('--budget',type=int,default=1);p.add_argument('--seed',type=int,default=42017)
    a=p.parse_args()
    if not 3<=a.domains<=17 or not 1<=a.budget or 2*a.budget+1>3 or a.cases<1:p.error('prototype requires 3<=domains<=17, budget=1, cases>=1')
    root=pathlib.Path(a.root).resolve();src=root/'results/n10/identifiability/report.json'
    if not src.is_file():p.error('N10 trace report missing: '+str(src))
    source=json.loads(src.read_text()); assert source['local_send_attempts']==837 and source['events_with_repeated_signature']==835
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Tests); result=unittest.TextTestRunner(verbosity=1).run(suite)
    if not result.wasSuccessful():raise SystemExit(2)
    rng=random.Random(a.seed); rows=[]
    for j in range(a.cases):
        ss=make_instance(rng,a.domains); opt,nodes=exact(ss,a.budget);gre=greedy(ss,a.budget)
        assert opt is not None and gre is not None and opt['cost']<=gre['cost']
        rows.append({'case':j,'sensors':ss if j<3 else None,'optimal':opt,'greedy':gre,'search_nodes':nodes})
    gaps=[r['greedy']['cost']-r['optimal']['cost'] for r in rows]
    summary={'cases':len(rows),'exact_cost_mean':round(statistics.mean(r['optimal']['cost'] for r in rows),4),'greedy_cost_mean':round(statistics.mean(r['greedy']['cost'] for r in rows),4),'greedy_strictly_worse_cases':sum(x>0 for x in gaps),'greedy_equal_cases':sum(x==0 for x in gaps),'max_absolute_cost_gap':max(gaps),'total_exhaustive_candidates':sum(r['search_nodes'] for r in rows)}
    report={'stage':'SPACEIDS_N13_WITNESS_PLACEMENT','status':'SYNTHETIC_PLACEMENT_OPTIMALITY_VERIFIED_NOT_Q1_NOVELTY','observed_n10_profile':{'send_attempts':837,'ambiguous_events':835,'source_sha256':hashlib.sha256(src.read_bytes()).hexdigest()},'model':{'history_space':[''.join(map(str,h)) for h in HIST],'independent_domain_assumption':True,'fault_budget':a.budget,'criterion':'pairwise separation >= 2b+1 domain-level observations for arbitrary Byzantine reports; missing observations not modeled','note':'Static observability masks and deployment costs are synthetic, not observed spacecraft properties. Optimality is exhaustive over all subsets.'},'summary':summary,'sample_cases':rows[:3],'tests_run':result.testsRun,'seed':a.seed}
    dst=root/'results/n13/witness_placement/report.json';dst.parent.mkdir(parents=True,exist_ok=True);dst.write_text(json.dumps(report,indent=2)+'\n')
    print('STATUS',report['status']);print('SUMMARY',json.dumps(summary,sort_keys=True));print('TESTS',result.testsRun,'REPORT',dst)
if __name__=='__main__':main()
