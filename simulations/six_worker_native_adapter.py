"""Native VIRA six-worker tuned-state adapter retained from the original study.

The portable launcher stages this file alongside the frozen plan and the same
native numerical executor. Only read-only replay entry points are retained.
"""
from pathlib import Path
import collections
import importlib.util
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(HERE.parent), str(ROOT / 'development/pa_a_state_strategy_validation'),
               str(ROOT / 'development/pa_a_effect_validation')]
from evaluate_reference_policies import read_json
from state_strategies import load_runner

PLAN = read_json(HERE / 'plan.json')
original_runner = load_runner('A-History')


class AuditState:
    """Maintain one policy's actual feedback and state, isolated by identity and trajectory."""
    def __init__(self,family,parameter,r0):
        """Validate policy configuration; start every identity at r0 with zero feedback."""
        if family not in ('Hold','Window','History') or not 0<=r0<=1:raise ValueError('Invalid policy')
        if family=='Window' and (type(parameter)is not int or parameter<1):raise ValueError('Invalid window')
        if family!='Window' and not (0<=parameter<=1 and (family!='History' or parameter>0)):raise ValueError('Invalid response')
        self.family=family;self.parameter=parameter;self.r0=r0
        self.states={};self.counts=collections.Counter();self.windows=collections.defaultdict(collections.deque)
    def get_reputation(self,worker_id):
        """Return the current identity state without creating feedback."""
        return self.states.get(worker_id,self.r0)
    def get_audit_count(self,worker_id):
        """Return completed individual audits only."""
        return self.counts[worker_id]
    def update_audited(self,worker_id,audit_bit):
        """Apply a binary completed observation; invalid feedback raises before mutation."""
        if audit_bit not in (0,1):raise ValueError('Audit feedback must be binary')
        if self.family=='Window':
            window=self.windows[worker_id];window.append(audit_bit)
            if len(window)>self.parameter:window.popleft()
            value=sum(window)/len(window)
        else:
            previous=self.r0 if self.family=='Hold' else self.get_reputation(worker_id)
            value=(1-self.parameter)*previous+self.parameter*audit_bit
        self.states[worker_id]=value;self.counts[worker_id]+=1
        return value


def make_runner(family,parameter):
    """Bind a private state adapter and independent feedback-list oracle to the original A runner."""
    module=load_runner('A-History');oracle=module.reference_round;history={}
    def state_factory(eta,r0):
        """Create a fresh custom state for this numeric_trace invocation."""
        return AuditState(family,parameter,r0)
    def independent_round(state,counts,submissions,anchor,selected,config,method,accepted_order=None):
        """Check original arithmetic then independently reconstruct custom state from all completed bits."""
        result=oracle(state,counts,submissions,anchor,selected,config,method,accepted_order)
        for worker,bit in zip(selected,result['bits']):
            history.setdefault(worker,[]).append(bit)
            feedback=history[worker]
            assert len(feedback)==result['counts_after'][worker]
            if family=='Window':result['after'][worker]=sum(feedback[-parameter:])/min(len(feedback),parameter)
            elif family=='Hold':result['after'][worker]=(1-parameter)*config['initial_reputation']+parameter*feedback[-1]
            else:
                expected=config['initial_reputation']
                for observed in feedback:expected=(1-parameter)*expected+parameter*observed
                result['after'][worker]=expected
        return result
    if family!='Equal':module.ReputationManager=state_factory;module.reference_round=independent_round
    def execute(episodes,config,task):
        """Execute one fresh trajectory with native locking/selection and no imported audit identities."""
        history.clear()
        return module.numeric_trace(episodes,config,'A-Equal' if family=='Equal' else 'A-History',task)
    return execute


class AuthorizedWorldContext:
    """Restrict the existing generator to the user's frozen new-world study split."""
    def __init__(self,split):
        """Use formal distribution semantics with an independently named local generator module."""
        self.split=split;self.plan={'scope':'formal'}
    def require_world(self,world):
        """Reject old-world identifiers or any identifier outside the frozen split."""
        if world not in PLAN['splits'][self.split]['worlds']:raise ValueError('World outside authorized split')


def generate_input(split,world):
    """Reuse the exact generator distribution with a private new seed namespace, without changing its file."""
    if split not in PLAN['splits']:raise ValueError('Unknown split')
    spec=importlib.util.spec_from_file_location('new_split_generator',ROOT/'development/joint_confidentiality/independent_study_plan.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    module.STUDY=PLAN['splits'][split]['namespace']
    return module.generate_world(AuthorizedWorldContext(split),world)


def event_periods(inputs):
    """Derive interruption and bias intervals from current generator output rather than old report labels."""
    anchors=inputs['anchors']['anchors'];periods={}
    for prefix,indices in [('gap',[i for i,a in enumerate(anchors) if a['gap_restore'] is None]),('wrong',[i for i,a in enumerate(anchors) if a['wrong']!=a['normal']])]:
        if not indices or indices!=list(range(min(indices),max(indices)+1)):raise ValueError('Noncontiguous event')
        periods[prefix+'_before']=list(range(min(indices)))
        periods[prefix+'_during']=indices;periods[prefix+'_after']=list(range(max(indices)+1,len(anchors)))
    return periods
