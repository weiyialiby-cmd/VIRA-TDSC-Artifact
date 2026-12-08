"""EPA NC publisher-hourly replay with exact inclusive audit thresholds."""
import collections
from fractions import Fraction
import hashlib
import struct

from . import graded as legacy
from .raw_schema import audit_result
from .vira_cloud.wire import execute_lock


def load_source(rule,budget,seed,prepared_inputs):
    """Build runtime-only rows with a shared exogenous nonce schedule and rule-specific audit references."""
    data=prepared_inputs
    task='VIRA-GRADED-NEW-DATA/EPA-NC/'+seed
    episodes=[]
    for t,row in enumerate(data['rows'][672:]):
        episodes.append(dict(reports=[None if x is None else float(Fraction(x)) for x in row['reports']],
          anchor=float(Fraction(row['reference_text'])) if row['reference_available'][rule] else None,
          selection_nonce=hashlib.sha256(f'{task}/{t}/selection_nonce'.encode()).hexdigest()[:32],
          capacity=budget if t%4==0 else 0))
    config=dict(workers=3,q_y=100,interval=[0,100000],n_cap=3,n_min=2,q_audit=.67,b_cap=budget,tolerance=data['calibration'][rule]['tau'])
    return dict(episodes=episodes,config=config,task=task,evaluation_start=336,timestamps=[r['timestamp'] for r in data['rows'][672:]])


def replay_method(source,method,c,stage,equal_events=None,prepared=None):
    """Run one EPA state bank; completed, integer-graded receipts change only later publication weights."""
    if stage not in ['A','B'] or (stage=='A' and equal_events is None) or (stage=='B' and equal_events is not None):raise ValueError('Fixed/native path contract mismatch')
    prepared=legacy.old.prepared_hours(source['episodes'],source['config'],source['task']) if prepared is None else prepared
    states=[legacy.FeedbackState(method) for _ in range(3)] if method is not None else []
    fixed=collections.defaultdict(list)
    for event in equal_events or []:fixed[event[0]].append(event)
    trace=dict(outputs=[],weights=[],roots=[],events=[],published=[],scored=[]);state_digest=hashlib.sha256();mass_digest=hashlib.sha256()
    for t,row in enumerate(prepared):
        weights=[]
        for state in states:
            weights.append(state.authorize(t)[1])
            state_digest.update(struct.pack('<'+'d'*len(state.values),*state.values))
            mass_digest.update(struct.pack('<'+'d'*len(state.masses),*state.masses))
        if not states:weights=[288]*3
        if stage=='B':
            root,positions=execute_lock(row,weights);identities=[row['order'][j] for j in positions];trace['roots'].append(root)
        else:
            identities=[e[1] for e in fixed[t]]
            if len(identities)!=len(set(identities)) or any(i not in row['order'] for i in identities) or len(identities)>row['count'] or (identities and not row['released']):raise ValueError('Invalid common completed event')
        output=sum(weights[i]*v for i,v in zip(row['order'],row['values']))/(100*sum(weights[i] for i in row['order'])) if row['released'] else None
        trace['outputs'].append(output);trace['weights'].append(weights);trace['published'].append(output is not None)
        trace['scored'].append(output is not None and source['episodes'][t]['anchor'] is not None)
        for i in identities:
            audit=audit_result(source['episodes'][t]['reports'][i],source['episodes'][t]['anchor'],source['config']['tolerance'])
            if stage=='A':assert audit['bit']==next(e[2] for e in fixed[t] if e[1]==i)
            score=float(audit['bit']) if method is None or method['feedback']=='binary' else audit['grade'] if method['feedback']=='graded' else c*audit['bit']
            trace['events'].append([t,i,audit['bit'],audit['category'],score])
            if states:states[i].observe(score,t)
    trace.update(states_sha=state_digest.hexdigest(),masses_sha=mass_digest.hexdigest())
    return trace
