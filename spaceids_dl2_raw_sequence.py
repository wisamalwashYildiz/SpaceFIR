#!/usr/bin/env python3
"""SpaceIDS DL2: honest raw-stream sequence pilot. No intervention boundary as an input.
One unit = independent NOS3 run; raw packet capture not phase aggregates.
Outputs gate BLOCKED when required packet timestamp/flow fields are missing.
"""
import argparse, collections, datetime as dt, hashlib, json, math, random
from pathlib import Path
import numpy as np

def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()

def stamp(v):
 if isinstance(v,(float,int)) and not isinstance(v,bool):
  x=float(v)
  if x>1e17:x/=1e9
  elif x>1e14:x/=1e6
  elif x>1e11:x/=1e3
  return x if 1e9<x<4e9 else None
 if isinstance(v,str):
  try:return stamp(float(v))
  except ValueError:
   try:return dt.datetime.fromisoformat(v.replace('Z','+00:00')).timestamp()
   except ValueError:return None
 return None

def select_record(obj):
 """Return (timestamp, src,dst,dport,bytes) only for interpretable packet records.
 Explicitly avoid treating free-form log dates as network timestamps.
 """
 if not isinstance(obj,dict):return None
 for child in ('packet','network','udp','frame'):
  if isinstance(obj.get(child),dict):obj={**obj,**obj[child]}
 t=None
 for k in ('timestamp_utc','ts_utc','timestamp','time_utc','time','ts','timestamp_unix','unix_ts','epoch','t'):
  if k in obj:
   t=stamp(obj[k]);
   if t is not None:break
 if t is None:return None
 def find(*keys):
  for k in keys:
   if k in obj and obj[k] is not None:return obj[k]
 src=find('src_ip','ip_src','source_ip','src','src_addr','source')
 dst=find('dst_ip','ip_dst','destination_ip','dst','dst_addr','destination')
 port=find('dst_port','udp_dstport','dport','destination_port','udp_dport')
 size=find('length','packet_length','udp_len','size','bytes','payload_length','len')
 try:
  if port is not None:port=int(port)
  if size is not None:size=int(size)
 except (TypeError,ValueError):return None
 if isinstance(src,dict) or isinstance(dst,dict):return None
 return t,str(src or ''),str(dst or ''),port,size

def packets(path):
 data=[];err=collections.Counter()
 with path.open('r',errors='replace') as f:
  for ln in f:
   try:rec=select_record(json.loads(ln))
   except (json.JSONDecodeError,UnicodeError):err['bad_json']+=1;continue
   if rec is None:err['no_parseable_packet_timestamp']+=1;continue
   data.append(rec)
 if not data:raise ValueError(f'No usable timestamped packet records in {path}: {dict(err)}')
 return data,dict(err)

def locate(root,runid):
 candidates=[root/'results/n4z'/runid/'radio_packets.jsonl',root/'results/n4z'/runid/'radio_capture.jsonl',root/'results/n4z'/runid/'radio_frames.jsonl',root/'results/n5d'/('n5l_'+runid)/'radio_packets.jsonl',root/'results/n5d'/('n5n_'+runid)/'radio_packets.jsonl']
 # The N14 campaign's radio capture may have been stored in the corresponding N4Z bundle.
 unique=[]
 for p in candidates:
  if p.exists() and p not in unique:unique.append(p)
 if len(unique)==1:return unique[0]
 if len(unique)>1:raise ValueError(f'Multiple candidates for {runid}: {unique}. Supply unique capture path through manifest')
 return None

def sequence(records,src_ip,dst_ip,bin_s=1,window=48):
 records=sorted(records); min_t=records[0][0];max_t=records[-1][0]
 if max_t-min_t<8:raise ValueError('Capture duration under 8 seconds')
 # first 48 consecutive bins; ALL run phases and no intervention boundaries
 x=np.zeros((window,6),dtype=np.float32)
 for t,src,dst,port,byt in records:
  i=int((t-min_t)//bin_s)
  if not 0<=i<window:continue
  x[i,0]+=1 # all timestamped observations
  if src==src_ip and dst==dst_ip:
   x[i,1]+=1
   if port==5011:x[i,2]+=1
  if byt is not None and byt>=0:x[i,3]+=byt
  if src==dst_ip:x[i,4]+=1
  if port in (5011,5013,6011):x[i,5]+=1
 return x,{'start_utc':min_t,'end_utc':max_t,'observed_seconds':max_t-min_t,'observed_packets':len(records),'nonzero_bins':int((x[:,0]>0).sum())}

def evaluate(y,p):
 y=np.asarray(y,dtype=int);p=np.asarray(p,dtype=float);pred=(p>=0.5).astype(int)
 return {'n':len(y),'correct':int((y==pred).sum()),'tp':int(((y==1)&(pred==1)).sum()),'fp':int(((y==0)&(pred==1)).sum()),'tn':int(((y==0)&(pred==0)).sum()),'fn':int(((y==1)&(pred==0)).sum()),'probabilities':p.round(6).tolist()}

def main():
 a=argparse.ArgumentParser();a.add_argument('--root',required=True);a.add_argument('--manifest');a.add_argument('--epochs',type=int,default=60);a.add_argument('--seed',type=int,default=42017);a.add_argument('--window',type=int,default=48);a.add_argument('--output');args=a.parse_args()
 root=Path(args.root).resolve();mp=Path(args.manifest) if args.manifest else root/'results/n14/n14_live_01/manifest.json';out=Path(args.output) if args.output else root/'results/dl2/raw_sequence/report.json';out.parent.mkdir(parents=True,exist_ok=True)
 if not mp.exists() and not args.manifest:
  found=[q for q in (root/'results/n14').rglob('*.json') if q.is_file() and 'manifest' in q.name.lower()] if (root/'results/n14').exists() else []
  if len(found)==1:mp=found[0]
 if not mp.exists():raise FileNotFoundError(f'Missing campaign manifest {mp}; use --manifest')
 manifest=json.loads(mp.read_text());trials=manifest['trials'];rows=[];issues=[]
 for tr in trials:
  rid=tr['runid'];p=locate(root,rid)
  if p is None:issues.append({'run':rid,'issue':'raw_radio_packet_jsonl_absent'});continue
  try:
   raw,errors=packets(p);seq,detail=sequence(raw,'172.21.0.4','172.21.0.18',window=args.window)
   rows.append({'trial':tr['trial_id'],'runid':rid,'split':tr['partition'],'label':int(tr['class']=='external_fault_surrogate'),'seq':seq,'source':str(p),'sha256':sha(p),'detail':detail,'errors':errors})
  except (ValueError,OSError) as e:issues.append({'run':rid,'issue':str(e)})
 report={'stage':'SPACEIDS_DL2_RAW_SEQUENCE_GROUP_HELDOUT','data':'actual timestamped NOS3 packet records, not N18 phase aggregates','manifest_sha256':sha(mp),'expected_runs':len(trials),'usable_runs':len(rows),'missing_or_invalid':issues,'phase_boundaries_supplied_to_model':False,'mission_cyberattack_ground_truth':False,'models':{},'limitations':['Only four heldout runs in original campaign','Network fault surrogate is not a verified cyberattack','No authenticated independent trust domains','No population significance claim']}
 if len(rows)!=len(trials):report['status']='BLOCKED_RAW_CAPTURE_INCOMPLETE';out.write_text(json.dumps(report,indent=2)+'\n');print('STATUS',report['status'],'USABLE',len(rows),'EXPECTED',len(trials));print('REPORT',out);return
 if len({r['runid'] for r in rows})!=len(rows):raise RuntimeError('duplicate run IDs (leakage)')
 train=[i for i,r in enumerate(rows) if r['split']=='development'];test=[i for i,r in enumerate(rows) if r['split']=='heldout']
 if len(train)<4 or len(test)<4 or set(rows[i]['label'] for i in train)!={0,1}:raise ValueError('insufficient independent runs or class coverage')
 X=np.stack([r['seq'] for r in rows]);y=np.array([r['label'] for r in rows]);mu=X[train].reshape(-1,6).mean(0);sd=X[train].reshape(-1,6).std(0);sd=np.where(sd<1e-5,1,sd);X=(X-mu)/sd
 # No val-based model choice on heldout; hyperparameters fixed.
 from sklearn.linear_model import LogisticRegression
 from sklearn.ensemble import RandomForestClassifier
 rng=np.random.default_rng(args.seed);random.seed(args.seed)
 flat=X.reshape(len(X),-1)
 trained={}
 for name,m in [('logistic',LogisticRegression(max_iter=2000,random_state=args.seed)),('rf',RandomForestClassifier(n_estimators=150,max_depth=4,random_state=args.seed))]:
  m.fit(flat[train],y[train]);p=m.predict_proba(flat[test])[:,1];report['models'][name]={'heldout':evaluate(y[test],p)};trained[name]=m
 import torch
 from torch import nn
 torch.manual_seed(args.seed);torch.set_num_threads(1)
 class GRU(nn.Module):
  def __init__(self):super().__init__();self.r=nn.GRU(6,24,batch_first=True);self.o=nn.Linear(24,1)
  def forward(self,x):return self.o(self.r(x)[1][-1]).flatten()
 class TCN(nn.Module):
  def __init__(self):super().__init__();self.c=nn.Sequential(nn.Conv1d(6,24,3,padding=2,dilation=2),nn.ReLU(),nn.Conv1d(24,24,3,padding=4,dilation=4),nn.ReLU());self.o=nn.Linear(24,1)
  def forward(self,x):return self.o(self.c(x.transpose(1,2))[:,:,:x.shape[1]].mean(-1)).flatten()
 class Transformer(nn.Module):
  def __init__(self):
   super().__init__();self.e=nn.Linear(6,24);self.pos=nn.Parameter(torch.zeros(1,args.window,24));self.t=nn.TransformerEncoder(nn.TransformerEncoderLayer(24,4,48,dropout=0,batch_first=True),1,enable_nested_tensor=False);self.o=nn.Linear(24,1)
  def forward(self,x):return self.o(self.t(self.e(x)+self.pos).mean(1)).flatten()
 tX=torch.from_numpy(X);tY=torch.tensor(y,dtype=torch.float32)
 for name,cls in [('gru',GRU),('tcn',TCN),('transformer',Transformer)]:
  torch.manual_seed(args.seed);net=cls();opt=torch.optim.AdamW(net.parameters(),lr=.003,weight_decay=.01)
  for _ in range(args.epochs):
   net.train();opt.zero_grad();loss=nn.functional.binary_cross_entropy_with_logits(net(tX[train]),tY[train]);loss.backward();nn.utils.clip_grad_norm_(net.parameters(),1.);opt.step()
  net.eval()
  with torch.no_grad():p=torch.sigmoid(net(tX[test])).numpy()
  report['models'][name]={'heldout':evaluate(y[test],p),'params':sum(v.numel() for v in net.parameters())};trained[name]=net
 # Blind channel-loss stress, with the SAME transformations for all models.
 # Results are robustness diagnostics, not adversarially certified security.
 report['stress']={}
 for scenario in ('drop_radio_5011','drop_all_features','shift_3s'):
  zz=X[test].copy()
  if scenario=='drop_radio_5011':zz[:,:,2]=0
  elif scenario=='drop_all_features':zz[:]=0
  elif scenario=='shift_3s':zz=np.roll(zz,3,axis=1)
  report['stress'][scenario]={}
  for name,mdl in trained.items():
   if name in ('logistic','rf'):probs=mdl.predict_proba(zz.reshape(len(zz),-1))[:,1]
   else:
    mdl.eval()
    with torch.no_grad():probs=torch.sigmoid(mdl(torch.from_numpy(zz))).numpy()
   report['stress'][scenario][name]=evaluate(y[test],probs)
 report['status']='RAW_SEQUENCE_PILOT_COMPLETED_NOT_Q1_PROOF';report['run_sources']=[{'trial':r['trial'],'runid':r['runid'],'split':r['split'],'sha256':r['sha256'],'detail':r['detail']} for r in rows]
 # Stress: independently evaluate a channel dropout using trained models rather than claiming an attacker guarantee.
 report['calibration']='Not fitted: four development runs insufficient for independent calibration';out.write_text(json.dumps(report,indent=2)+'\n')
 print('STATUS',report['status'],'RUNS',len(rows),'TRAIN',len(train),'HELDOUT',len(test));
 for name,m in report['models'].items():print(name,m['heldout'])
 print('REPORT',out)
if __name__=='__main__':main()
