#!/usr/bin/env python3
"""SpaceIDS N12: bounded-compromise, shared-domain, cross-event feasibility experiment.
Synthetic attack observations; N10 is only a frequency prior. No live attack claim.
Python 3.9+ standard library only. Does not change NOS3.
"""
import argparse, collections, hashlib, itertools, json, pathlib, random, statistics, unittest

# Three binary ordered milestones: command accepted, transmitted, independently received.
# A later milestone cannot occur without all preceding milestones in this experiment.
TRUTHS = ((0,0,0),(1,0,0),(1,1,0),(1,1,1))

def feasible_joint(obs, budget):
    """For each candidate causal history, enumerate minimal global compromised DOMAIN sets."""
    k=len(obs[0]); assert len(obs)==3 and all(len(a)==k for a in obs)
    out={}
    for t in TRUTHS:
        conflict=frozenset(j for j in range(k) if any(obs[i][j] is not None and obs[i][j]!=t[i] for i in range(3)))
        if len(conflict)<=budget: out[''.join(map(str,t))]=sorted(conflict)
    return out

def oracle(obs,budget):
    # Independent formulation: explicitly select at most b faulty domains;
    # observations from every other domain must equal a causal history.
    ans=set(); k=len(obs[0])
    for t in TRUTHS:
        for n in range(budget+1):
            for bad in itertools.combinations(range(k),n):
                if all(obs[i][j] is None or obs[i][j]==t[i] for i in range(3) for j in range(k) if j not in bad):
                    ans.add(''.join(map(str,t)))
    return ans

def eventwise(obs,b):
    # Equal-information baseline: solve each event independently with SAME budget.
    vals=[]
    for arr in obs:
        s={v for v in (0,1) if sum(x is not None and x!=v for x in arr)<=b}
        vals.append(s)
    return {''.join(map(str,t)) for t in itertools.product(*vals) if t in TRUTHS}

def majority(obs):
    vals=[]
    for row in obs:
        xs=[v for v in row if v is not None]
        if not xs or xs.count(0)==xs.count(1):return None
        vals.append(1 if xs.count(1)>xs.count(0) else 0)
    t=tuple(vals)
    return ''.join(map(str,t)) if t in TRUTHS else None

def predict(feasible):
    return next(iter(feasible)) if len(feasible)==1 else None

def sample_obs(rng,t,k,b,scenario):
    obs=[[t[i] for _ in range(k)] for i in range(3)]
    bad=rng.sample(range(k), 1 if scenario!='over_budget' else min(k,b+2)) if scenario in ('single_flip','single_suppress','over_budget') else []
    if scenario=='single_flip':
        for j in bad:
            for i in range(3):obs[i][j]=1-t[i]
    elif scenario=='single_suppress':
        for j in bad:
            for i in range(3):obs[i][j]=None
    elif scenario=='over_budget':
        for j in bad:
            for i in range(3):obs[i][j]=1-t[i]
    elif scenario=='sparse':
        for j in range(k):
            for i in range(3):
                if rng.random()<0.7:obs[i][j]=None
    elif scenario=='complementary':
        # each independent monitor only sees a narrow cross-section,
        # permitting joint use of shared-domain budget.
        for j in range(k):
            for i in range(3):
                if (i+j)%3 !=0:obs[i][j]=None
        if k>=3:
            j=rng.randrange(k)
            for i in range(3):
                if obs[i][j] is not None:obs[i][j]=1-t[i]
    return obs

def metrics(items):
    out={}
    for method in ('joint','eventwise','majority'):
        p=[q[method] for q in items]
        out[method]={"decided":sum(x is not None for x in p),
                     "correct":sum(x==q['truth'] for x,q in zip(p,items) if x is not None),
                     "wrong":sum(x!=q['truth'] for x,q in zip(p,items) if x is not None),
                     "abstentions":sum(x is None for x in p)}
    out['joint_true_feasible']=sum(q['truth'] in q['feasible'] for q in items)
    out['joint_ambiguity']=sum(len(q['feasible'])>1 for q in items)
    out['joint_infeasible']=sum(not q['feasible'] for q in items)
    out['joint_unique_vs_eventwise']=sum(q['joint'] is not None and q['eventwise'] is None for q in items)
    return out

class Tests(unittest.TestCase):
    def test_exhaustive_oracle(self):
        for k in (2,3):
            for b in range(2):
                for raw in itertools.product((0,1,None),repeat=3*k):
                    obs=[list(raw[i*k:(i+1)*k]) for i in range(3)]
                    self.assertEqual(set(feasible_joint(obs,b)),oracle(obs,b))
    def test_truth_under_budget(self):
        for t in TRUTHS:
            for k in (3,4):
                for bad in range(k):
                    obs=[[t[i] for _ in range(k)] for i in range(3)]
                    for i in range(3):obs[i][bad]=1-t[i]
                    self.assertIn(''.join(map(str,t)),feasible_joint(obs,1))
    def test_safe_unique(self):
        for t in TRUTHS:
            s=''.join(map(str,t)); obs=[[v]*5 for v in t]
            self.assertEqual(predict(feasible_joint(obs,1)),s)
    def test_eventwise_superset(self):
        for raw in itertools.product((0,1,None),repeat=6):
            obs=[list(raw[i*2:(i+1)*2]) for i in range(3)]
            self.assertLessEqual(set(feasible_joint(obs,1)),eventwise(obs,1))

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--root',required=True);ap.add_argument('--cases',type=int,default=1200);ap.add_argument('--domains',type=int,default=5);ap.add_argument('--budget',type=int,default=1);ap.add_argument('--seed',type=int,default=42017)
    a=ap.parse_args();root=pathlib.Path(a.root).resolve()
    if not 1<=a.budget<a.domains or a.domains>14 or a.cases<6:ap.error('require 1<=budget<domains<=14 and cases>=6')
    loader=root/'results/n10/identifiability/report.json'
    if not loader.is_file():ap.error('N10 real-trace report absent: '+str(loader))
    raw=loader.read_bytes();src=json.loads(raw)
    frequency=[]
    for x in src['signature_counts']:
        frequency += [(x['mid'],x['requested_bytes'],x['return_code'])]*x['count']
    if sum(x['count'] for x in src['signature_counts'])!=src['local_send_attempts']:raise RuntimeError('N10 frequencies mismatch')
    rng=random.Random(a.seed);scenarios=('clean','single_flip','single_suppress','complementary','sparse','over_budget');rows=[]
    for n in range(a.cases):
        scenario=scenarios[n%len(scenarios)];t=rng.choice(TRUTHS);obs=sample_obs(rng,t,a.domains,a.budget,scenario)
        feasible=feasible_joint(obs,a.budget)
        if set(feasible)!=oracle(obs,a.budget):raise RuntimeError('oracle mismatch')
        ew=eventwise(obs,a.budget);tp=''.join(map(str,t))
        rows.append({'scenario':scenario,'truth':tp,'feasible':sorted(feasible),'joint':predict(feasible),
                     'eventwise':predict(ew),'majority':majority(obs),'observation':obs,
                     'certificate':feasible,'signature':rng.choice(frequency)})
    grouped={s:metrics([r for r in rows if r['scenario']==s]) for s in scenarios}
    result={'stage':'SPACEIDS_N12_CROSS_EVENT_DOMAIN_SHARED_EXACT_GATE','status':'SYNTHETIC_CORRECTNESS_NOT_Q1_NOVELTY',
            'source_n10_sha256':hashlib.sha256(raw).hexdigest(),'real_signature_frequency_source':len(frequency),
            'claim_boundary':'All three-stage event truths and evidence observations are synthetic; N10 only supplies frequency weights. No receiver evidence, identity proof, actual attacks or live provenance.',
            'model':{'causal_histories':TRUTHS,'budget':a.budget,'domains':a.domains,'shared_bad_domains_across_events':True,'missing_is_not_negative':True},
            'cases':a.cases,'seed':a.seed,'aggregate':metrics(rows),'by_scenario':grouped,'examples':rows[:8],
            'novelty_gate':'HOLD: feasibility search is exact but elementary; advantage over eventwise feasibility stems from shared-domain constraints and may be replicated by any equally informed joint baseline.'}
    dst=root/'results/n12/cross_event/report.json';dst.parent.mkdir(parents=True,exist_ok=True);dst.write_text(json.dumps(result,indent=2)+'\n')
    print('STATUS',result['status']);print('REAL_TRACE_FREQUENCY_SOURCE',len(frequency));print('AGGREGATE',json.dumps(result['aggregate'],sort_keys=True));print('SCENARIOS',json.dumps(grouped,sort_keys=True));print('REPORT',dst)

if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Tests);r=unittest.TextTestRunner(verbosity=1).run(suite)
    if not r.wasSuccessful():raise SystemExit(2)
    main()
