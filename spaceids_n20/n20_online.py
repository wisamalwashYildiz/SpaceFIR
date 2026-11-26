#!/usr/bin/env python3
"""SpaceIDS N20, read-only chronological per-second ingress replay.

Not a deployed live IDS: uses a privileged radio-namespace capture, a retrospective
verified host journal, and phase boundaries for OFFLINE LABELS ONLY. No attack attribution.
"""
import argparse, collections, datetime as dt, hashlib, json, math, pathlib, re, sys


def timestamp(value):
    if isinstance(value,(int,float)):return float(value)
    s=str(value).replace('Z','+00:00')
    s=re.sub(r'(\.\d{6})\d+(?=(?:[+-]\d{2}:\d{2})?$)',r'\1',s)
    return dt.datetime.fromisoformat(s).timestamp()


def ip_from_inspect(p):
    value=json.loads(p.read_text()); value=value[0] if isinstance(value,list) else value
    ips={i['IPAddress'] for i in value['NetworkSettings']['Networks'].values() if i.get('IPAddress')}
    if len(ips)!=1:raise ValueError('ambiguous IP: '+str(p))
    return next(iter(ips))


def load_trial(root,tr,guard):
    rid=tr['runid']; folder=root/'results/n5d'/(('n5l_' if tr['class']=='authorized' else 'n5n_')+rid)
    if not folder.is_dir(): raise ValueError('missing evidence folder '+str(folder))
    ev=[json.loads(s) for s in (folder/'interventions.jsonl').read_text().splitlines() if s.strip()]
    times={row['event']:timestamp(row['utc']) for row in ev}
    b,s,r,e=(times[k] for k in ('baseline_start','suspend','resume','recovery_end'))
    if not b<s<r<e:raise ValueError('bad order')
    # Labels are assigned here for scoring only and are NOT passed into classify().
    intervals=[('baseline',b+guard,s-guard),('intervention',s+guard,r-guard),('recovery',r+guard,e-guard)]
    label_map={}
    for phase,lo,hi in intervals:
        for sec in range(math.ceil(lo),math.floor(hi)):
            if sec in label_map:raise ValueError('window overlap')
            label_map[sec]=(phase,int(phase=='intervention' and tr['class']!='authorized'))
    if not label_map:raise ValueError('no evaluation windows')
    first=min(label_map);last=max(label_map)
    # Replay all second bins between the first and last evaluation timestamps in natural order.
    # Excluded transition bins still update detector state. No oracle phase reset.
    counts=collections.Counter(); bad=0
    flight=ip_from_inspect(folder/'flight_container_inspect.json')
    radio=ip_from_inspect(folder/'radio_container_inspect.json')
    for line in (folder/'radio_packets.jsonl').open():
        if not line.strip():continue
        try:
            row=json.loads(line);sec=math.floor(timestamp(row['time_utc']))
            if first<=sec<=last and row.get('src')==flight and row.get('dst')==radio and row.get('proto')=='UDP' and row.get('dest_port')==5011 and row.get('bytes',0)>0:
                counts[sec]+=1
        except (TypeError,KeyError,ValueError,OverflowError): bad+=1
    if bad:raise ValueError(f'malformed capture lines {bad}')
    # Reuse N16's exact ground decoding + existing journal verifier; note the
    # latter is retrospective and not independent spacecraft ACK evidence.
    sys.path.insert(0,str(root/'spaceids_n16'))
    try:
        from n16_compete import read_trial, verify_intent
    except ImportError as x: raise ValueError('requires existing spaceids_n16/n16_compete.py') from x
    n16=read_trial(root,tr,guard)
    ground={w['sec']:w['count'] for w in n16['windows']}
    # Ground bins in excluded transitions are unknown: never silently treat them as 0.
    valid,reason=verify_intent(root,rid)
    pause=resume=None
    if valid:
        journal=root/'results/n11'/f'controller_dispatch_{rid}.jsonl'
        intents=[x['body'] for x in map(json.loads,journal.read_text().splitlines()) if x.get('type')=='intent']
        pause=next(timestamp(x['issued_unix']) for x in intents if x['action']=='pause')
        resume=next(timestamp(x['issued_unix']) for x in intents if x['action']=='resume')
    observations=[]
    for sec in range(first,last+1):
        # Timestamp-flooring instead of rounded future interpolation.
        intent=bool(valid and pause<=sec<resume)
        phase,target=label_map.get(sec,(None,None))
        observations.append({'sec':sec,'ingress':counts[sec],'ground':ground.get(sec),
                             'intent':intent,'phase':phase,'target':target})
    return {'trial':tr['trial_id'],'partition':tr['partition'],'runid':rid,
            'observations':observations,'intent_reason':reason,'ingress_packets':sum(counts.values())}


def classify(observations,ground_cut,ingress_cut,mode):
    """Online causal decision: takes timestamp-ordered observables only, no labels/phase."""
    out=[]
    for w in observations:
        g=w['ground'];ing=w['ingress'];auth=w['intent']
        if g is None:out.append(None);continue
        deficit=g<=ground_cut
        if mode=='B0':p=int(deficit)
        elif mode=='B3':p=int(deficit and not auth)
        elif mode in ('B4_equal_info','candidate'):
            # Radio ingress continuing during downlink silence is an observable link cut.
            # Strongest same-information simple rule gets this information too.
            p=int(deficit and (ing>ingress_cut or not auth))
        else:raise ValueError(mode)
        out.append(p)
    return out


def evaluate(trials,ground_cut,ingress_cut,mode):
    tot=collections.Counter();per=[]
    for tr in trials:
        decisions=classify(tr['observations'],ground_cut,ingress_cut,mode)
        c=collections.Counter()
        for w,p in zip(tr['observations'],decisions):
            if w['target'] is None:continue
            if p is None:c['missing']+=1;continue
            key='tp' if p and w['target'] else 'fp' if p else 'fn' if w['target'] else 'tn'
            c[key]+=1
        tot.update(c)
        per.append({'trial':tr['trial'],**{k:c[k] for k in ('tp','fp','tn','fn','missing')}})
    if tot['missing']:raise ValueError('missing scored ground observation')
    return {'tp':tot['tp'],'fp':tot['fp'],'tn':tot['tn'],'fn':tot['fn'],
            'recall':tot['tp']/(tot['tp']+tot['fn']) if tot['tp']+tot['fn'] else None,
            'fpr':tot['fp']/(tot['fp']+tot['tn']) if tot['fp']+tot['tn'] else None,
            'per_run':per}


def run(root,campaign,guard):
    p=root/'results/n14'/campaign
    manifest=json.loads((p/'manifest.json').read_text())
    validation=json.loads((p/'n15_validation.json').read_text())
    if validation['totals']['errors'] or len(manifest['trials'])!=8:raise ValueError('invalid campaign prerequisites')
    trials=[load_trial(root,tr,guard) for tr in manifest['trials']]
    dev=[t for t in trials if t['partition']=='development']; test=[t for t in trials if t['partition']=='heldout']
    if len(dev)!=4 or len(test)!=4:raise ValueError('split mismatch')
    # Fully specified grid, optimized only on development runs. Fixed FPR <=5%,
    # then maximize recall; simple deterministic tie-break.
    best={}
    for model in ('B0','B3','B4_equal_info','candidate'):
        candidates=[]
        for gc in (0,1,2,4,6,8,10):
            for ic in (0,2,10,25,50):
                m=evaluate(dev,gc,ic,model)
                allowed=m['fpr'] is not None and m['fpr']<=.05
                candidates.append((allowed,m['recall'] if m['recall'] is not None else -1,
                                   -(m['fpr'] or 0),-gc,-ic,gc,ic,m))
        pool=[x for x in candidates if x[0]] or candidates
        chosen=max(pool,key=lambda x:x[:5]); gc,ic=chosen[5:7]
        best[model]={'settings':{'ground_threshold':gc,'ingress_threshold':ic},
                     'development':chosen[7], 'heldout':evaluate(test,gc,ic,model),
                     'development_fpr_budget_met':bool([x for x in candidates if x[0]])}
    result={'stage':'SPACEIDS_N20_CAUSAL_PER_SECOND_PRIVILEGED_INGRESS_PILOT',
     'source':'Existing N14 real NOS3 captures only. Retrospective host-intent verification.',
     'not_online_operational':'Packet capture replay is chronological, but ingest not delivered to ground and authorization validated retrospectively.',
     'development_runs':[t['trial'] for t in dev],'heldout_runs':[t['trial'] for t in test],
     'models':best,
     'proof_gates':{'chronological_ingress_replay':True,
        'perfect_n19_posthoc_phase_classifier_not_reused':True,
        'candidate_strictly_beats_equal_information_B4':False,
        'independently_trusted_radio_ingress':False,'unique_onboard_ack':False,
        'published_literature_beaten':False},
     'limitations':['Only two held-out trials per class',
       'No causal explanation or security proof from high ingress alone',
       'Transition guards/phase markers used for offline evaluation only',
       'Both B4 and candidate use exactly the same features and rule: no novelty claim',
       'Ground and radio capture clocks assumed synchronized by NOS3 host',
       'Unsigned/missing host controller intent treated conservatively; no spacecraft receipt proof']}
    dst=p/'n20_online_pilot.json';dst.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({'stage':result['stage'],'heldout':{k:v['heldout'] for k,v in best.items()},'proof_gates':result['proof_gates']},indent=2))
    print('OUTPUT',dst)
    return 0


def selftest():
    assert timestamp('2026-10-24T23:31:12.814016279+00:00')==timestamp('2026-10-24T23:31:12.814016+00:00')
    x=[{'ground':0,'ingress':99,'intent':True,'target':1,'phase':'intervention'},
       {'ground':0,'ingress':0,'intent':True,'target':0,'phase':'intervention'}]
    assert classify(x,0,20,'B4_equal_info')==[1,0]
    assert classify(x,0,20,'candidate')==[1,0]
    assert classify(x,0,20,'B3')==[0,0]
    print('N20_SELFTEST_PASS')

if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--self-test',action='store_true');a.add_argument('--project',default='.');a.add_argument('--campaign',default='n14_live_01');a.add_argument('--guard-seconds',type=float,default=2.)
    args=a.parse_args()
    if args.self_test:selftest()
    else:sys.exit(run(pathlib.Path(args.project).resolve(),args.campaign,args.guard_seconds))
