#!/usr/bin/env python3
"""N16 conservative common-data pilot: ground-only versus verified-intent-aware rules.
Labels and phase windows are used only after detector predictions, never as inputs.
Whole NOS3 runs are the tuning/evaluation unit. No spacecraft ACK/contact claims.
"""
import argparse,collections,datetime as dt,hashlib,hmac,json,pathlib,statistics,sys,tempfile

def canon(o):return json.dumps(o,sort_keys=True,separators=(',',':')).encode()
def when(s):return dt.datetime.fromisoformat(str(s).replace('Z','+00:00')).timestamp()
def verify_intent(root,rid):
    j=root/'results/n11'/f'controller_dispatch_{rid}.jsonl'
    key=pathlib.Path.home()/'.local/share/spaceids/n11/controller.key'
    if not j.is_file():return False,'no_journal'
    if not key.is_file() or key.stat().st_mode&0o077:return False,'missing_or_insecure_key'
    try:
        k=key.read_bytes(); rows=[json.loads(x) for x in j.read_text().splitlines() if x.strip()]
        intents=[x for x in rows if x.get('type')=='intent'];results=[x for x in rows if x.get('type')=='dispatch_result']
        if len(k)!=32 or len(intents)!=2 or len(results)!=2:return False,'journal_cardinality'
        specs={(1,'pause'),(2,'resume')}
        if {(int(x['body']['sequence']),x['body']['action']) for x in intents}!=specs:return False,'wrong_intents'
        if any(x['body']['run']!=rid or not hmac.compare_digest(hmac.new(k,canon(x['body']),hashlib.sha256).hexdigest(),x['mac']) for x in intents):return False,'invalid_mac_or_run'
        if {(x['sequence'],x['run']) for x in results}!={(1,rid),(2,rid)} or any(x.get('exit_code')!=0 or x.get('status')!='returned' for x in results):return False,'failed_dispatch'
        return True,'two_valid_host_intents'
    except (ValueError,KeyError,TypeError,OSError) as e:return False,'invalid_journal_'+type(e).__name__

def read_trial(root,t,guard=2):
    rid=t['runid'];cl=t['class'];base=root/'results/n5d'/(('n5l_' if cl=='authorized' else 'n5n_')+rid)
    events=[json.loads(x) for x in (base/'interventions.jsonl').read_text().splitlines() if x.strip()]
    b={x['event']:when(x['utc']) for x in events if x.get('event') in ('baseline_start','suspend','resume','recovery_end')}
    if len(b)!=4 or not b['baseline_start']<b['suspend']<b['resume']<b['recovery_end']:raise ValueError('bad_phase_order_'+rid)
    # Absolute seconds from wall clock. Exclude transition-edge seconds before segmenting.
    phases=[('baseline',b['baseline_start']+guard,b['suspend']-guard),('intervention',b['suspend']+guard,b['resume']-guard),('recovery',b['resume']+guard,b['recovery_end']-guard)]
    windows=[]
    for name,a,z in phases:
        # One-second fixed windows entirely within each guarded interval.
        import math
        for sec in range(math.ceil(a),math.floor(z)):
            windows.append({'sec':sec,'phase':name,'count':0,'target':int(name=='intervention' and cl!='authorized')})
    counts=collections.Counter(); malformed=0
    p=root/'results/n4z'/rid/'crypto_ground_6011.jsonl'
    for line in p.open():
        if not line.strip():continue
        try:
            r=json.loads(line)
            if int(r.get('length_bytes',r.get('bytes',0)))<=0:continue
            sec=int(when(r.get('timestamp_utc') or r.get('time_utc') or r.get('utc') or r.get('timestamp')))
            counts[sec]+=1
        except (ValueError,TypeError,KeyError):malformed+=1
    for x in windows:x['count']=counts[x['sec']]
    if malformed:raise ValueError(f'malformed_ground_rows_{rid}_{malformed}')
    if len(windows)<9:raise ValueError('insufficient_windows_'+rid)
    valid_intent,reason=verify_intent(root,rid)
    # Authorization is known from a validated controller record ONLY, not trial truth or manifest class.
    # Time-bounded authorization: signed pause issued before the transition; resume issued after it.
    # Conservative fallback uses no authorization if the full journal cannot be authenticated.
    if valid_intent:
        journal=[json.loads(x) for x in (root/'results/n11'/f'controller_dispatch_{rid}.jsonl').read_text().splitlines()]
        pause=next(x['body']['issued_unix'] for x in journal if x.get('type')=='intent' and x['body']['action']=='pause')
        resume=next(x['body']['issued_unix'] for x in journal if x.get('type')=='intent' and x['body']['action']=='resume')
        if not pause<resume:raise ValueError('bad_signed_intent_order_'+rid)
        # Signed intent is not flight acceptance. Window pre-expiry is controller intent only.
        for x in windows:x['authorized_intent']=int(pause<=x['sec']<resume)
    else:
        for x in windows:x['authorized_intent']=0
    return {'trial_id':t['trial_id'],'runid':rid,'partition':t['partition'],'truth_class':cl,'windows':windows,'trusted_intent':valid_intent,'intent_reason':reason}

def predict(seq, threshold, persistence, kind):
    strikes=0;output=[]
    for x in seq:
        if x['count']<=threshold: strikes+=1
        else:strikes=0
        raw=int(strikes>=persistence)
        if kind=='B0':answer=raw
        elif kind=='B3':answer=raw and not x['authorized_intent']
        elif kind=='candidate':
            # Conservative policy: abstain on a ground deficit with signed intent but no spacecraft ACK;
            # otherwise follow the same evidence threshold as equally informed B3.
            answer='abstain' if raw and x['authorized_intent'] else raw
        else:raise ValueError(kind)
        output.append(answer)
    return output

def evaluate(runs,parameter,kind):
    tp=fp=tn=fn=abst=total=0;per_run=[]
    for t in runs:
        pred=predict(t['windows'],*parameter,kind)
        c=collections.Counter()
        for x,y in zip(t['windows'],pred):
            total+=1
            if y=='abstain':abst+=1;c['abstain']+=1;continue
            key=('tp' if x['target'] else 'fp') if y else ('fn' if x['target'] else 'tn')
            c[key]+=1;tp+=key=='tp';fp+=key=='fp';tn+=key=='tn';fn+=key=='fn'
        per_run.append({'trial_id':t['trial_id'],**{k:c[k] for k in ('tp','fp','tn','fn','abstain')},'seconds':len(t['windows'])})
    benign=tn+fp;attack=tp+fn
    return {'tp':tp,'fp':fp,'tn':tn,'fn':fn,'abstain':abst,'seconds':total,
      'coverage':(total-abst)/total if total else None,
      'recall':tp/attack if attack else None,'fpr':fp/benign if benign else None,
      'false_alert_seconds_per_100_benign':100*fp/benign if benign else None,
      'per_run':per_run}

def select(train,kind):
    # Equal budgets and parameter search for all methods; deterministic tie-break.
    options=[(th,p) for th in (0,1,2,4,6,8,10) for p in (1,2,3)]
    scored=[]
    for opt in options:
        s=evaluate(train,opt,kind)
        # Avoid selecting zero-FP degenerate rule by optimizing sensitivity at FPR <= 5%.
        eligible=s['fpr'] is not None and s['fpr']<=.05 and s['recall'] is not None
        scored.append((eligible,s['recall'] if s['recall'] is not None else -1,-s['fpr'] if s['fpr'] is not None else -1,-opt[1],-opt[0],opt,s))
    eligible=[x for x in scored if x[0]]
    chosen=max(eligible or scored,key=lambda x:x[:5])
    return chosen[5],chosen[6],bool(eligible)

def run(root,campaign):
    base=root/'results/n14'/campaign
    manifest=json.loads((base/'manifest.json').read_text())
    validation=json.loads((base/'n15_validation.json').read_text())
    if len(manifest['trials'])!=8 or validation['totals']['errors'] or not validation['proof_gates']['authorized_descriptive_causality']:
        raise ValueError('N14/N15 prerequisite not met')
    if {t['runid'] for t in manifest['trials']}!={t['runid'] for t in validation['trials']}:raise ValueError('N15/N14 run mismatch')
    if any(t['status']!='finished' for t in manifest['trials']):raise ValueError('unfinished campaign')
    trials=[read_trial(root,t) for t in manifest['trials']]
    train=[t for t in trials if t['partition']=='development'];test=[t for t in trials if t['partition']=='heldout']
    if len(train)!=4 or len(test)!=4:raise ValueError('partition mismatch')
    models={}
    for kind in ('B0','B3','candidate'):
        param,tr,eligible=select(train,kind)
        models[kind]={'chosen_params':{'low_packet_threshold':param[0],'persistence_seconds':param[1]},'training':tr,'training_fpr_budget_met':eligible,'heldout':evaluate(test,param,kind)}
    # Candidate abstentions cannot be treated as correct negatives. Under no circumstance declare a win by selective prediction.
    can=models['candidate']['heldout'];strong=models['B3']['heldout']
    cand_recall=can['recall'];base_recall=strong['recall'];
    out={'stage':'N16_HONEST_EQUAL_INFORMATION_HELDOUT_PILOT','campaign':campaign,
      'design':'Only ground packet rates + authenticated host-controller pause/resume intent; no ACK/contact/radio observability for IDS',
      'training_run_ids':[t['trial_id'] for t in train],'heldout_run_ids':[t['trial_id'] for t in test],
      'source':'N14 independent NOS3 runs, 2-second guarded phases, one-second UTC bins, fixed split',
      'intent_verification':[{k:t[k] for k in ('trial_id','trusted_intent','intent_reason')} for t in trials],
      'models':models,
      'limitations':['Authorized vs fault labels appear only after prediction in evaluation','Auth intent is not spacecraft ACK','Radio process pause is not malicious RF jamming','Abstentions lower coverage and are excluded from recall denominator but never credited as TN','Only two heldout runs per class: descriptive pilot, no significance claim','Not a reproduction of three literature algorithms'],
      'proof_gates':{'candidate_strictly_beats_B3': bool(cand_recall is not None and base_recall is not None and cand_recall>base_recall and can['fpr'] is not None and strong['fpr'] is not None and can['fpr']<=strong['fpr'] and can['coverage']==1), 'published_literature_beaten':False,'unique_cfs_ack':False,'independent_orbital_contact':False}}
    out['verdict']='EQUAL_INFORMATION_PILOT_NO_LITERATURE_SUPERIORITY' if not out['proof_gates']['candidate_strictly_beats_B3'] else 'PILOT_STRICT_B3_ADVANTAGE_REQUIRES_MORE_INDEPENDENT_RUNS'
    dest=base/'n16_competitive_pilot.json';dest.write_text(json.dumps(out,indent=2)+'\n')
    return out,dest

def self_test():
    seq=[{'count':15,'authorized_intent':0},{'count':0,'authorized_intent':1},{'count':0,'authorized_intent':1},{'count':0,'authorized_intent':0}]
    assert predict(seq,0,1,'B0')==[0,1,1,1]
    assert predict(seq,0,1,'B3')==[0,False,False,True]
    assert predict(seq,0,1,'candidate')==[0,'abstain','abstain',1]
    print('N16_SELFTEST_PASS')

def main():
    p=argparse.ArgumentParser();p.add_argument('--project',default='.');p.add_argument('--campaign',default='n14_live_01');p.add_argument('--self-test',action='store_true');a=p.parse_args()
    if a.self_test:self_test();return
    out,path=run(pathlib.Path(a.project).resolve(),a.campaign)
    print(json.dumps({'verdict':out['verdict'],'training_runs':out['training_run_ids'],'heldout_runs':out['heldout_run_ids'],'intent_verification':out['intent_verification'],'heldout':{k:{p:m['heldout'][p] for p in ('recall','fpr','coverage','tp','fp','tn','fn','abstain')} for k,m in out['models'].items()},'proof_gates':out['proof_gates']},indent=2));print('OUTPUT',path)
if __name__=='__main__':main()
