"""Fixed-rule development-site replay from externally prepared hourly inputs."""
import fractions
import hashlib
import math
import struct

from .data import CONFIG, read_json
from .vira_cloud.policies import PolicyState
from .vira_cloud.wire import prepare_rounds, execute_lock, simulate_rptd

DIRECT = {"Equal": {"kind": "Equal"}}


def load_source(dataset,split,budget,seed,prepared_dir):
    """Convert the original rational hourly inputs and preserve natural time, masks and prewarm continuity."""
    directory=prepared_dir/dataset
    if dataset=='senseurcity':
        rows=read_json(directory/'offline_hourly_inputs.json');rows=rows[:672] if split=='calibration' else rows[672:]
        start=0 if split=='calibration' else 336
    else:rows=read_json(directory/('calibration_hours.json' if split=='calibration' else 'hourly_inputs.json'));start=0
    cal=read_json(directory/'calibration.json');config={**CONFIG,'rounds':len(rows),'tolerance':cal['tolerance_centigrid']/100,'b_cap':budget}
    task=f'VIRA-ADAPTIVE-REAL-TRANSFER-20261115/{dataset}/{split}/{seed}'
    episodes=[]
    for t,row in enumerate(rows):
        reports=[None]*6 if row['raw_means'] is None else [float(fractions.Fraction(x)) for x in row['raw_means']]
        anchor=None if row['reference'] is None else float(fractions.Fraction(row['reference']))
        if any(x is not None and (not math.isfinite(x) or not 0<=x<=1000) for x in reports+[anchor]):raise ValueError('Illegal real report domain')
        episodes.append(dict(reports=reports,anchor=anchor,selection_nonce=hashlib.sha256(f'{task}/{t}/selection_nonce'.encode()).hexdigest()[:32],capacity=budget if t%4==0 else 0))
    return dict(dataset=dataset,split=split,task=task,config=config,episodes=episodes,evaluation_start=start,timestamps=[r['timestamp'] for r in rows])


def prepared_hours(episodes,config,task):
    """Cache only method-independent wire prefixes and apply the original natural-hour capacity clock."""
    prepared=prepare_rounds(episodes,config,task)
    for row,episode in zip(prepared,episodes):row['count']=min(row['count'],episode['capacity'])
    return prepared


def replay(episodes,config,task,method,prepared=None):
    """Run a fresh private state bank; save exact pre-feedback paths and whole-stream state hashes."""
    if method['kind']=='RPTD':
        encoded=[{**e,'reports':[None if v is None else round(100*v)/100 for v in e['reports']]} for e in episodes]
        result=simulate_rptd(encoded,method['quorum'])
        return dict(outputs=result['outputs'],reasons=result['reasons'],events=[],weights=[],branches=[],actions=[],roots=[],states_sha=None,masses_sha=None)
    prepared=prepared_hours(episodes,config,task) if prepared is None else prepared
    states=[PolicyState(method) for _ in range(6)] if method['kind']!='Equal' else []
    result=dict(outputs=[],events=[],weights=[],branches=[],actions=[],roots=[],reasons=[])
    state_hash=hashlib.sha256();mass_hash=hashlib.sha256()
    for t,row in enumerate(prepared):
        weights=[];branches=[];actions=[]
        for state in states:
            action,branch,weight,_=state.authorize(t);weights.append(weight);branches.append(branch);actions.append(action)
            state_hash.update(struct.pack('<16d',*state.states()));mass_hash.update(struct.pack('<'+str(len(state.masses))+'d',*state.masses))
        if not states:weights=[288]*6;branches=[255]*6;actions=[255]*6
        root,selected=execute_lock(row,weights)
        output=sum(weights[i]*v for i,v in zip(row['order'],row['values']))/(100*sum(weights[i] for i in row['order'])) if row['released'] else None
        result['outputs'].append(output);result['weights'].append(weights);result['branches'].append(branches);result['actions'].append(actions);result['roots'].append(root)
        for position in selected:
            identity=row['order'][position];bit=row['bits'][position];result['events'].append([t,identity,bit])
            if states:states[identity].observe(bit,t)
    result.update(states_sha=state_hash.hexdigest(),masses_sha=mass_hash.hexdigest())
    return result
