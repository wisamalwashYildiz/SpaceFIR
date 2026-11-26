#!/usr/bin/env python3
"""SpaceIDS N11: exact compromise-bounded reconstruction; synthetic witnesses
anchored to a real N10 MID histogram, NOT a live attack experiment.
No dependencies other than Python 3.9+ standard library.
"""
import argparse, collections, hashlib, itertools, json, pathlib, random, statistics, sys, unittest

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def feasible(observed, budget):
    """For each binary truth hypothesis, <= budget independent domains may lie.
    None means missing observation, not evidence for either hypothesis.
    """
    out=[]
    for truth in (0,1):
        bad=tuple(i for i,x in enumerate(observed) if x is not None and x!=truth)
        if len(bad)<=budget: out.append({'truth':truth,'minimum_compromised_domains':list(bad)})
    return out

def oracle(observed,budget):
    # Independent reference: exhaustive subsets of compromised domains.
    n=len(observed); ans=set()
    for b in range(budget+1):
        for subset in itertools.combinations(range(n),b):
            s=set(subset)
            for truth in (0,1):
                if all(x is None or i in s or x==truth for i,x in enumerate(observed)):
                    ans.add(truth)
    return sorted(ans)

def majority(obs):
    xs=[x for x in obs if x is not None]
    return None if not xs or 2*sum(xs)==len(xs) else int(2*sum(xs)>len(xs))

def intersection(obs):
    xs={x for x in obs if x is not None}
    return next(iter(xs)) if len(xs)==1 else None

def verdict(fs):
    if len(fs)==1:return fs[0]['truth']
    return None

def run_experiment(rows, seed, cases, budget, domains):
    rng=random.Random(seed); scenarios=['clean','one_domain_flip','one_domain_suppression','one_domain_forgery','coordinated_over_budget','high_loss']
    rec=[]; groupkeys=[]
    for item in rows:
        groupkeys.extend([(item['mid'],item['requested_bytes'],item['return_code'])]*item['count'])
    if not groupkeys:raise ValueError('Empty real signature histogram')
    for i in range(cases):
        key=groupkeys[rng.randrange(len(groupkeys))]
        # Synthetic truth: a controlled event is present or absent. Real trace only supplies
        # event signature frequency; no claim that real spacecraft events were attacked.
        truth=rng.randrange(2)
        scenario=scenarios[i%len(scenarios)]
        obs=[truth]*domains
        if scenario=='one_domain_flip':obs[rng.randrange(domains)]=1-truth
        if scenario=='one_domain_suppression':obs[rng.randrange(domains)]=None
        if scenario=='one_domain_forgery':obs[rng.randrange(domains)]=1-truth
        if scenario=='coordinated_over_budget':
            for j in rng.sample(range(domains),max(budget+1,domains-budget)):obs[j]=1-truth
        if scenario=='high_loss':
            for j in rng.sample(range(domains),domains-1):obs[j]=None
        fs=feasible(obs,budget); exact=oracle(obs,budget)
        if [x['truth'] for x in fs]!=exact:raise AssertionError(('oracle divergence',obs,fs,exact))
        pred=verdict(fs); maj=majority(obs); cons=intersection(obs)
        rec.append({'id':i,'signature':list(key),'scenario':scenario,'truth':truth,'observations':obs,
                    'feasible_truths':exact,'candidate':pred,'majority':maj,'unanimity':cons,
                    'certificate':fs,'oracle_agrees':True})
    def score(method):
        called=[x for x in rec if x[method] is not None]
        bad=[x for x in called if x[method]!=x['truth']]
        return {'decided':len(called),'abstained':len(rec)-len(called),'coverage':round(len(called)/len(rec),6),
                'wrong':len(bad),'precision_on_decisions':round((len(called)-len(bad))/len(called),6) if called else None,
                'wrong_under_budget':sum(x[method]!=x['truth'] for x in called if x['scenario']!='coordinated_over_budget'),
                'wrong_over_budget':sum(x[method]!=x['truth'] for x in called if x['scenario']=='coordinated_over_budget')}
    bysc={}
    for s in scenarios:
        rs=[x for x in rec if x['scenario']==s]
        bysc[s]={'cases':len(rs),'ambiguous':sum(len(x['feasible_truths'])==2 for x in rs),'infeasible':sum(not x['feasible_truths'] for x in rs),
                  'candidate_decided':sum(x['candidate'] is not None for x in rs)}
    return {'cases':cases,'seed':seed,'budget':budget,'independent_domains_assumed':domains,
            'candidate':score('candidate'),'majority':score('majority'),'unanimity':score('unanimity'),
            'scenario_results':bysc,'oracle_mismatches':0,'sample_records':rec[:min(12,len(rec))],
            'failure_examples':[x for x in rec if x['scenario']=='coordinated_over_budget' and x['candidate'] is not None and x['candidate']!=x['truth']][:5]}

class Tests(unittest.TestCase):
    def test_exhaustive(self):
        for n in range(1,7):
            for obs in itertools.product((None,0,1),repeat=n):
                for b in range(n+1):
                    self.assertEqual([x['truth'] for x in feasible(obs,b)],oracle(obs,b))
    def test_no_false_certification_in_model(self):
        for n in range(2,6):
            for b in range(n):
                for truth in (0,1):
                    for obs in itertools.product((None,0,1),repeat=n):
                        if sum(x is not None and x!=truth for x in obs)>b:continue
                        f=feasible(obs,b)
                        self.assertIn(truth,[x['truth'] for x in f])
                        if len(f)==1:self.assertEqual(f[0]['truth'],truth)
    def test_no_duplicate_domain_inflation(self):
        obs=[1,None,0]
        self.assertEqual([x['truth'] for x in feasible(obs,1)],[0,1])
        self.assertEqual([x['truth'] for x in feasible([1,1,1,0],1)],[1])
        # The latter result requires THREE genuinely independent 1-voting domains.
    def test_all_missing(self):
        self.assertEqual([x['truth'] for x in feasible([None]*5,1)],[0,1])

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--root',required=True);ap.add_argument('--cases',type=int,default=1200);ap.add_argument('--budget',type=int,default=1);ap.add_argument('--domains',type=int,default=5);ap.add_argument('--seed',type=int,default=42017)
    a=ap.parse_args();root=pathlib.Path(a.root).resolve()
    if not(0<=a.budget<a.domains<=10) or a.cases<6:ap.error('Require 0<=budget<domains<=10 and cases>=6')
    source=root/'results/n10/identifiability/report.json'
    if not source.is_file():ap.error(f'Missing {source}; execute N10 first')
    real=json.loads(source.read_text())
    if real.get('stage')!='SPACEIDS_N10_REAL_TRACE_IDENTIFIABILITY_GATE':ap.error('Unexpected N10 source')
    test=unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    results=unittest.TextTestRunner(verbosity=1,stream=sys.stderr).run(test)
    if not results.wasSuccessful():raise RuntimeError('Gate tests failed')
    analysis=run_experiment(real['signature_counts'],a.seed,a.cases,a.budget,a.domains)
    report={'stage':'SPACEIDS_N11_COMPROMISE_BOUNDED_RECONSTRUCTION','status':'SYNTHETIC_MODEL_VERIFIED_NOT_LIVE_ATTACK_PROOF',
        'source_n10_sha256':sha(source),'source_real_send_attempts':real['local_send_attempts'],
        'source_real_ambiguous_events':real['events_with_repeated_signature'],
        'model':{'truth_states':[0,1],'observation_states':[0,1,None],
                 'compromise':'At most b genuinely independent domains may report arbitrary 0/1; missing observations carry no polarity',
                 'certificate':'For each candidate truth, explicit minimal disagreement-domain set. An empty feasible set indicates model inconsistency, not a proved event.',
                 'limitation':'Domain independence, authentication, ground-truth event identity and honest-domain guarantees are assumptions NOT established in current NOS3 capture.'},
        'experiment':analysis,
        'novelty_assessment':'No Q1 novelty claim: exact binary voting under bounded corruptions is elementary; N11 is a correctness and negative-control gate.',
        'next_hard_gate':'Cross-event temporal constraints and real authenticated per-packet identity with independent receiver and genuine compromise-domain evidence.'}
    out=root/'results/n11/certified_reconstruction/report.json';out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(report,indent=2)+'\n')
    print('STATUS',report['status']);print('REAL_SOURCE_SENDS',real['local_send_attempts'],'AMBIGUOUS',real['events_with_repeated_signature'])
    for k in ('candidate','majority','unanimity'):print(k.upper(),analysis[k])
    print('ORACLE_MISMATCHES',analysis['oracle_mismatches'],'TESTS',results.testsRun,'REPORT',out)

if __name__=='__main__':main()
