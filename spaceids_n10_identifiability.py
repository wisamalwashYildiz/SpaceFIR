#!/usr/bin/env python3
"""N10: observational-identifiability gate on REAL N9 logs.
Read-only, rejects packet-level pairing without independent packet identity.
Usage: python3 spaceids_n10_identifiability.py --root PROJECT --run RESULTS_N4Z
"""
import argparse,collections,hashlib,json,pathlib,re,sys
W=re.compile(r'SPACEIDS_WITNESS\s+v=2\s+stage=TO_LAB_UDP_SEND\s+mid=(\d+)\s+req=(\d+)\s+rc=(-?\d+)')
CI=re.compile(r'SPACEIDS_WITNESS\s+v=1\s+stage=CI_SB_RECEIVED\s+mid=(\d+)')

def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()

def main():
 p=argparse.ArgumentParser();p.add_argument('--root',required=True);p.add_argument('--run',required=True);a=p.parse_args()
 root=pathlib.Path(a.root).resolve();run=pathlib.Path(a.run).resolve()
 if not run.is_dir() or not (run/'cfs.log').is_file():raise ValueError('Run folder and cfs.log required')
 if root not in run.parents:raise ValueError('Run must be inside project root')
 witnesses=[];ci=[]
 for line_no,line in enumerate((run/'cfs.log').open(errors='replace'),1):
  m=W.search(line)
  if m:witnesses.append(dict(line=line_no,mid=int(m[1]),req=int(m[2]),rc=int(m[3])))
  m=CI.search(line)
  if m:ci.append(dict(line=line_no,mid=int(m[1])))
 if not witnesses:raise ValueError('No TO_LAB_UDP_SEND witnesses in canonical cfs.log')
 # (Message ID, length, return) is a signature, NOT a packet identifier.
 signatures=collections.Counter((x['mid'],x['req'],x['rc']) for x in witnesses)
 ambiguous=sum(n for n in signatures.values() if n>1)
 uniquely_signed=sum(n for n in signatures.values() if n==1)
 mids=collections.Counter(x['mid'] for x in witnesses)
 apids=collections.Counter(str(x['mid']&0x7ff) for x in witnesses)
 debugpath=run/'n4z_cfs_debug_audit.json'
 debug=json.loads(debugpath.read_text()) if debugpath.exists() else {}
 remote={str(k):int(v) for k,v in (debug.get('candidate_apid_histogram') or {}).items()}
 common=sorted(set(apids)&set(remote),key=int)
 # Purely marginal histogram upper bound. NEVER equate to witnessed delivery.
 upper=sum(min(apids[k],remote[k]) for k in common)
 hist=[{'apid':int(k),'local_send_count':apids[k],'debug_capture_count':remote.get(k,0),'histogram_upper_bound':min(apids[k],remote.get(k,0))} for k in sorted(apids,key=int)]
 equal=sum(apids[k]==remote.get(k,0) for k in apids)
 status='NON_IDENTIFIABLE_WITH_CURRENT_WITNESS'
 result={
  'stage':'SPACEIDS_N10_REAL_TRACE_IDENTIFIABILITY_GATE','status':status,
  'run':str(run),'input_sha256':{'cfs.log':sha(run/'cfs.log'),'n4z_cfs_debug_audit.json':sha(debugpath) if debugpath.exists() else None},
  'local_send_attempts':len(witnesses),'local_success_count':sum(x['rc']==x['req'] for x in witnesses),
  'ci_receipt_events':len(ci),'unique_signatures':len(signatures),
  'uniquely_signed_events':uniquely_signed,'events_with_repeated_signature':ambiguous,
  'distinct_mids':len(mids),'signature_counts':[{'mid':k[0],'requested_bytes':k[1],'return_code':k[2],'count':v} for k,v in sorted(signatures.items())],
  'debug_capture_datagrams':debug.get('cfs_udp_datagrams_recorded'),
  'aggregate_apid_overlap_upper_bound':upper,'matching_apid_marginal_count':equal,
  'aggregate_apid_histograms':hist,
  'interpretation':{
    'repeated_signature_is_unique_packet_id':False,
    'aggregate_overlap_is_delivered_count':False,
    'capture_channel':debug.get('source'),
    'independent_receipt_per_packet_verified':False,
    'explanation':'Current witness has MID, requested byte count, socket return code. Repeated signatures are observationally indistinguishable, and UDP/5013 may represent a different output/debug channel. Marginal APID equality/overlap never establishes pairing or delivery.',
    'necessary_next_evidence':'Capture the exact packet bytes and time at the actual TO_LAB UDP destination and independently retain a sender-side packet digest/sequence at the send boundary; pair by (digest, sequence, endpoint, time window) under explicit collision and buffering assumptions.'
  },
  'research_gate': 'HOLD_PACKET_LEVEL_PROVENANCE__READY_FOR_EVENT_SIGNATURE_AMBIGUITY_STUDY'
 }
 out=root/'results/n10/identifiability/report.json';out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(result,indent=2)+'\n')
 print('STATUS',status);print('SEND_ATTEMPTS',len(witnesses),'UNIQUE_SIGNATURES',len(signatures),'UNIQUE_SIGNATURE_EVENTS',uniquely_signed,'AMBIGUOUS_SIGNATURE_EVENTS',ambiguous)
 print('DEBUG_APID_HISTOGRAM_OVERLAP_UPPER_BOUND',upper,'NOT_PACKET_MATCHES');print('REPORT',out)
 return 0
if __name__=='__main__':
 try:sys.exit(main())
 except Exception as e: print('ERROR:',e,file=sys.stderr);sys.exit(2)
