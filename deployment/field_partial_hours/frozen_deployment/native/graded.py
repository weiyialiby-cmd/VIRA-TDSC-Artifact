"""Original numerical binary and graded feedback state and audit paths."""
import collections
import hashlib
import math
import struct

from . import transfer as old
from .vira_cloud.wire import execute_lock

GRADES = [1.0, .75, .5, 0.0]
POOL = [('Hold', 1), ('Window', 2), ('History', .75), ('Window', 16)]
METHODS = {
    'BinaryHistory': dict(family='History', parameter=.5, feedback='binary'),
    'BinaryHold': dict(family='Hold', parameter=1, feedback='binary'),
    'GradedHold': dict(family='Hold', parameter=1, feedback='graded'),
}


def audit_result(report,reference,tolerance):
    """Compute audit-only centigrid residual and fixed grade, rejecting disagreement with the original success test."""
    if reference is None or report is None or not math.isfinite(report) or not math.isfinite(reference) or tolerance<=0:raise ValueError('Audit requires admitted finite report and reference')
    residual=abs(round(100*report)/100-reference);ratio=residual/tolerance
    category=0 if ratio<=.25 else 1 if ratio<=.5 else 2 if ratio<=1 else 3
    bit=int(residual<=tolerance)
    if bit!=int(category<3):raise ArithmeticError('Ratio boundary disagrees with original audit; no silent boundary change')
    return dict(residual=residual,ratio=ratio,category=category,bit=bit,grade=GRADES[category])


class FeedbackState:
    """Keep only this method's delivered scalar scores; reports, references and uncompleted grades are not inputs."""
    def __init__(self,method):
        """Start neutral states, optional four equal expert masses, and no completed feedback."""
        self.method=method;self.specs=POOL if method['family']=='FixedShare' else [(method['family'],method['parameter'])]
        self.values=[.5]*len(self.specs);self.masses=[.25]*4 if method['family']=='FixedShare' else [];self.scores=[];self.last_feedback=None
    def authorize(self,t):
        """Return pre-feedback reputation and original integer coefficient at natural hour t."""
        if self.last_feedback is not None and t<=self.last_feedback:raise ValueError('Current/future feedback cannot authorize this submission')
        reputation=math.fsum(w*r for w,r in zip(self.masses,self.values))/math.fsum(self.masses) if self.masses else self.values[0]
        return reputation,round(1000*(.05+.95*reputation**2))
    def observe(self,score,t):
        """Score old experts, apply off-diagonal Fixed Share, then update every candidate using this completed score."""
        if not math.isfinite(score) or not 0<=score<=1 or (self.last_feedback is not None and t<=self.last_feedback):raise ValueError('Invalid completed feedback')
        if self.masses:
            rate,share=self.method['parameter'];post=[w*math.exp(-rate*(r-score)**2) for w,r in zip(self.masses,self.values)];total=sum(post)
            self.masses=[((1-share)*w+share*(total-w)/3)/total for w in post]
        self.scores.append(score)
        for index,(family,parameter) in enumerate(self.specs):
            if family=='Hold':self.values[index]=(1-parameter)*.5+parameter*score
            elif family=='History':self.values[index]=(1-parameter)*self.values[index]+parameter*score
            else:
                recent=self.scores[-parameter:];self.values[index]=sum(recent)/len(recent)
        self.last_feedback=t


def replay_feedback(source,method,c,stage,equal_events=None,prepared=None):
    """Replay a scalar-score method; A consumes verified Equal events, B independently locks and selects audits."""
    if stage not in ['A','B'] or (stage=='A' and equal_events is None) or (stage=='B' and equal_events is not None):raise ValueError('Invalid fixed/native audit contract')
    episodes=source['episodes'];config=source['config'];prepared=old.prepared_hours(episodes,config,source['task']) if prepared is None else prepared
    fixed=collections.defaultdict(list)
    for t,i,bit in equal_events or []:fixed[t].append((i,bit))
    states=[FeedbackState(method) for _ in range(6)];trace=dict(outputs=[],weights=[],roots=[],events=[]);state_hash=hashlib.sha256();mass_hash=hashlib.sha256()
    for t,row in enumerate(prepared):
        weights=[]
        for state in states:
            _,weight=state.authorize(t);weights.append(weight);state_hash.update(struct.pack('<'+str(len(state.values))+'d',*state.values));mass_hash.update(struct.pack('<'+str(len(state.masses))+'d',*state.masses))
        if stage=='B':root,selected=execute_lock(row,weights);identities=[row['order'][j] for j in selected];trace['roots'].append(root)
        else:
            identities=[i for i,_ in fixed[t]]
            if len(identities)!=len(set(identities)) or any(i not in row['order'] for i in identities) or len(identities)>row['count'] or (identities and not row['released']):raise ValueError('Invalid common audit events')
        output=sum(weights[i]*v for i,v in zip(row['order'],row['values']))/(100*sum(weights[i] for i in row['order'])) if row['released'] else None
        trace['outputs'].append(output);trace['weights'].append(weights)
        for identity in identities:
            audit=audit_result(episodes[t]['reports'][identity],episodes[t]['anchor'],config['tolerance'])
            if stage=='A':assert audit['bit']==dict(fixed[t])[identity]
            score=float(audit['bit']) if method['feedback']=='binary' else audit['grade'] if method['feedback']=='graded' else c*audit['bit']
            trace['events'].append([t,identity,audit['bit'],audit['category'],score]);states[identity].observe(score,t)
    trace.update(states_sha=state_hash.hexdigest(),masses_sha=mass_hash.hexdigest())
    return trace


class BetaRate:
    """One worker's Beta(1,1) posterior mean for completed binary receipts."""

    def __init__(self):
        """Initialize equal prior success and failure counts."""
        self.passes = 0
        self.receipts = 0

    def predict(self):
        """Give the reliability to map into the next authorized integer weight."""
        return (1 + self.passes) / (2 + self.receipts)

    def observe(self, bit):
        """Count only completed binary feedback, without time decay or a window."""
        if bit is None:
            return
        if type(bit) not in (int, bool) or bit not in (0, 1):
            raise ValueError("Expected a completed binary audit receipt")
        self.passes += bit
        self.receipts += 1
