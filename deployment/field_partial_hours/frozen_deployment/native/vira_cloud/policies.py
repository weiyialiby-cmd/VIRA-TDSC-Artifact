"""Completed-feedback rules and general-N mixtures; no reports or evaluator labels are inputs."""
import hashlib
import itertools
import json
import math
from .fixed_state import FixedState

PARAMETERS={'Hold':[0,.05,.1,.25,.5,.75,1],'Window':[1,2,4,8,16],'History':[.05,.1,.25,.5,.75,1]}
ACTIONS=[]
ALIASES={}
for family,parameters in PARAMETERS.items():
    for parameter in parameters:
        name=f'{family}_{parameter}'
        if family in ('Window','History') and parameter==1:ALIASES[name]=6
        else:ALIASES[name]=len(ACTIONS);ACTIONS.append(dict(name=name,family=family,parameter=parameter))


def method_id(method):
    """Name each exact rule or expert pool without merging different declared configurations."""
    if method['kind']=='rule':return 'rule_r%d_q%d_a%s'%(method['r'],method['q'],'_'.join(f'{i:02d}' for i in method['actions']))
    return method['kind']+'_'+hashlib.sha256(json.dumps(method,sort_keys=True,separators=(',',':')).encode()).hexdigest()[:24]


def rule(r,q,actions):
    """Construct a bounded ordered failure/count rule with three explicit branch actions."""
    if type(r)is not int or r<1 or r>4 or type(q)is not int or q<1 or q>16 or len(actions)!=3 or any(type(a)is not int or not 0<=a<16 for a in actions):raise ValueError('Invalid rule')
    return dict(kind='rule',r=r,q=q,actions=list(actions))


def grid(design,thresholds):
    """Enumerate the complete predeclared Cartesian action product without branch pruning."""
    return [rule(*thresholds,actions) for actions in itertools.product(design['action_ids'],repeat=3)]


def fixed_methods():
    """Represent all16 fixed actions as explicit equal-action rules; aliases remain in metadata."""
    return [rule(2,4,[a]*3) for a in range(16)]


def expert_method(kind,experts,parameter=None):
    """Validate a global-action expert pool, including the one-expert Fixed Share boundary."""
    if kind not in ('Mixture','FixedShare') or not experts or len(set(experts))!=len(experts) or any(a not in range(16) for a in experts):raise ValueError('Invalid expert pool')
    if kind=='FixedShare' and (parameter is None or parameter[0]<=0 or not 0<=parameter[1]<1):raise ValueError('Invalid Fixed Share parameters')
    return dict(kind=kind,experts=list(experts),parameter=list(parameter) if parameter is not None else None)


class PolicyState:
    """Keep all16 candidate recurrences on this method's actual private feedback stream."""

    def __init__(self,method):
        """Start neutral candidate states and equal expert masses without fabricated feedback."""
        self.method=method;self.candidates=[FixedState(a['family'],a['parameter']) for a in ACTIONS]
        self.bits=[];self.last_round=-1;count=len(method.get('experts',[]));self.masses=[1/count]*count if count else []

    def states(self):
        """Read the16 states in the frozen canonical order."""
        return [candidate.predict() for candidate in self.candidates]

    def authorize(self,t):
        """Choose before round t; current or future feedback cannot be used to authorize t."""
        if type(t)is not int or t<=self.last_round:raise ValueError('Noncausal authorization')
        method=self.method
        if method['kind']=='rule':
            r=method['r'];branch=0 if len(self.bits)>=r and not any(self.bits[-r:]) else 1 if len(self.bits)<=method['q'] else 2
            action=method['actions'][branch];prediction=self.candidates[action].predict()
        else:
            action=255;branch=255;states=[self.candidates[a].predict() for a in method['experts']]
            prediction=sum(states)/len(states) if method['kind']=='Mixture' else math.fsum(w*s for w,s in zip(self.masses,states))/math.fsum(self.masses)
        return action,branch,round(1000*(.05+.95*prediction**2)),prediction

    def observe(self,bit,t):
        """Score old experts, share across the other N−1 experts, then update every candidate."""
        if type(bit) not in (int,bool) or bit not in (0,1) or type(t)is not int or t<=self.last_round:raise ValueError('Invalid completed feedback')
        if self.method['kind']=='FixedShare':
            rate,share=self.method['parameter'];experts=self.method['experts'];count=len(experts)
            if count==1:self.masses=[1.]
            else:
                post=[w*math.exp(-rate*(self.candidates[a].predict()-bit)**2) for w,a in zip(self.masses,experts)];total=sum(post)
                self.masses=[((1-share)*w+share*(total-w)/(count-1))/total for w in post]
        for candidate in self.candidates:candidate.observe(bit)
        self.bits.append(int(bit));self.last_round=t

    def snapshot(self):
        """Record actual feedback and exact masses for deterministic segmented continuation."""
        return dict(bits=self.bits,last_round=self.last_round,masses=self.masses)

    @classmethod
    def restore(cls,method,snapshot):
        """Rebuild candidate recurrences and retain exact stored expert masses."""
        state=cls(method)
        for bit in snapshot['bits']:
            for candidate in state.candidates:candidate.observe(bit)
        state.bits=snapshot['bits'][:];state.last_round=snapshot['last_round'];state.masses=snapshot['masses'][:]
        return state
