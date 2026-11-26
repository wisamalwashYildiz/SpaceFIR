#!/usr/bin/env python3
"""DL4: read-only run-grouped shortcut and counterfactual falsification.
No intervention phase boundaries are features. NO intrusion/novelty claim.
"""
import argparse, json, hashlib, itertools, collections
from pathlib import Path
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler

def load(root, manifest):
 import spaceids_dl2_raw_sequence as d
 m=json.loads(manifest.read_text()); rows=[]
 for r in m['trials']:
  p=d.locate(root,r['runid'])
  if p is None:raise FileNotFoundError('Missing raw capture: '+r['runid'])
  raw,err=d.packets(p)
  # fixed first 64 s, no class-dependent duration or intervention-derived landmark
  seq,meta=d.sequence(raw,'172.21.0.4','172.21.0.18',window=64)
  rows.append(dict(id=r['trial_id'],run=r['runid'],y=int(r['class']=='external_fault_surrogate'),split=r['partition'],seq=seq, duration=meta['observed_seconds'],hash=d.sha(p),parsing=err))
 if len(rows)!=8 or len({r['run'] for r in rows})!=8:raise ValueError('Expected eight distinct NOS3 launches')
 if collections.Counter(r['split'] for r in rows)!={'development':4,'heldout':4}:raise ValueError('Original partition mismatch')
 return rows

def predict(x,y,tr,te,kind,seed):
 scaler=StandardScaler();a=scaler.fit_transform(x[tr]);b=scaler.transform(x[te])
 if len(set(y[tr]))<2:return np.repeat(int(y[tr][0]),len(te))
 model=LogisticRegression(max_iter=2000,random_state=seed) if kind=='logistic' else RandomForestClassifier(n_estimators=150,max_depth=4,random_state=seed,n_jobs=1)
 model.fit(a,y[tr]);return model.predict(b)

def scores(y,p):
 return dict(n=len(y),correct=int(sum(y==p)),tp=int(sum((y==1)&(p==1))),fp=int(sum((y==0)&(p==1))),tn=int(sum((y==0)&(p==0))),fn=int(sum((y==1)&(p==0))))

def run(rows,seed):
 y=np.array([r['y'] for r in rows]);seq=np.stack([r['seq'] for r in rows]);tr=np.array([i for i,r in enumerate(rows) if r['split']=='development']);te=np.array([i for i,r in enumerate(rows) if r['split']=='heldout'])
 if set(y[tr])!={0,1} or set(y[te])!={0,1}:raise ValueError('Original partitions must be balanced')
 report={'stage':'SPACEIDS_DL4_SHORTCUT_AND_NEGATIVE_CONTROL','status':'FALSIFICATION_ONLY_NO_Q1_PROOF','units':'independently launched NOS3 runs','source_runs':[{'id':r['id'],'split':r['split'],'label':int(r['y']),'duration_s':round(r['duration'],4),'sha256':r['hash']} for r in rows], 'tasks':{},'permutation':{},'warnings':['Only four heldout launches','Fault surrogate is not a validated cyberattack','No trusted authorization/flight ack/payload identity at the actual IDS boundary','Post-hoc score not deployable online','No calibrated uncertainty or independent trust-domain proof']}
 for window in [8,16,24,32,48]:
  x=seq[:,:window,:].reshape(8,-1)
  # equal-information baselines and channel ablation, fitted afresh using development only
  for variant in ['all','without_5011','only_5011','time_reversed']:
   z=x.copy()
   if variant in ('without_5011','only_5011','time_reversed'):
    a=seq[:,:window,:].copy()
    if variant=='without_5011':a[:,:,2]=0
    if variant=='only_5011':
     other=np.zeros_like(a);other[:,:,2]=a[:,:,2];a=other
    if variant=='time_reversed':a=a[:,::-1,:]
    z=a.reshape(8,-1)
   result={}
   for model in ['logistic','rf']:
    pred=predict(z,y,tr,te,model,seed);result[model]=scores(y[te],pred)
   report['tasks'][f'prefix_{window}s__{variant}']=result
 # leave-one-run-out is diagnostic; never call it an independent heldout performance estimate
 for model in ['logistic','rf']:
  for window in [8,16,24,32,48]:
   x=seq[:,:window,:].reshape(8,-1);pred=np.empty(8,dtype=int)
   for test in range(8):pred[test]=predict(x,y,np.array([i for i in range(8) if i!=test]),np.array([test]),model,seed)[0]
   report['tasks'][f'loo_{window}s__{model}']={'diagnostic_not_heldout':True,**scores(y,pred)}
 # With only 2+2 original development set, all exact balanced permutations, evaluate heldout only
 for window in [8,24,32]:
  z=seq[:,:window,:].reshape(8,-1);p=[]
  for combo in itertools.combinations(range(len(tr)),2):
   yp=y.copy();yp[tr]=0;yp[tr[list(combo)]]=1
   pred=predict(z,yp,tr,te,'logistic',seed);p.append(int(sum(pred==y[te])))
  observed=int(sum(predict(z,y,tr,te,'logistic',seed)==y[te]));report['permutation'][str(window)]={'observed_correct':observed,'balanced_train_label_permutation_correct_counts':p,'not_statistical_significance_test':True}
 # trivial metadata-only fully predicts label: label leakage in acquisition protocols
 durations=np.array([[r['duration']] for r in rows]);p=predict(durations,y,tr,te,'logistic',seed)
 report['duration_only_shortcut']=scores(y[te],p)
 report['duration_nonoverlap']=bool(max(r['duration'] for r in rows if r['y']==0)<min(r['duration'] for r in rows if r['y']==1) or max(r['duration'] for r in rows if r['y']==1)<min(r['duration'] for r in rows if r['y']==0))
 report['recommendation']='Freeze these 8 runs for negative controls. Next: randomized equal-duration NOS3 sessions with benign/unauthorized command cases, source-side sequence+digest and independent receiver confirmation.'
 return report

def main():
 p=argparse.ArgumentParser();p.add_argument('--root',required=True);p.add_argument('--manifest');p.add_argument('--seed',type=int,default=42017);p.add_argument('--output');a=p.parse_args()
 root=Path(a.root).resolve();manifest=Path(a.manifest) if a.manifest else root/'results/n14/n14_live_01/manifest.json';out=Path(a.output) if a.output else root/'results/dl4/falsification/report.json'
 if not manifest.exists():raise FileNotFoundError(manifest)
 rows=load(root,manifest);report=run(rows,a.seed);out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(report,indent=2)+'\n')
 print('STATUS',report['status'],'RUNS',len(rows),'DURATION_NONOVERLAP',report['duration_nonoverlap']);print('DURATION_SHORTCUT',report['duration_only_shortcut'])
 for horizon in [8,16,24,32,48]:
  print('PREFIX',horizon,'BASE',report['tasks'][f'prefix_{horizon}s__all'],'ONLY_5011',report['tasks'][f'prefix_{horizon}s__only_5011'])
 print('REPORT',out)
if __name__=='__main__':main()
