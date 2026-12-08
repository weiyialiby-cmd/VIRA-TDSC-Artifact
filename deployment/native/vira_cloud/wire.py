"""Original canonical wire bytes and audit selection, extracted without cryptographic imports."""
import hashlib
import json
import math
from enum import Enum
from dataclasses import dataclass
from typing import Optional
from .canonical import canonical_serialize,canonical_hash_hex

class AnchorStatus(str, Enum):
    VALID_ANCHOR = "VALID_ANCHOR"
    VALID_NO_ANCHOR = "VALID_NO_ANCHOR"
    VERIFICATION_FAILED = "VERIFICATION_FAILED"

@dataclass(frozen=True)
class AnchorStateRecord:
    """Represent valid anchor, valid no-anchor, or verification failure distinctly."""

    task_id: str
    round_index: int
    status: AnchorStatus
    anchor_value: Optional[float] = None
    delta_t: Optional[float] = None
    source_id: Optional[str] = None
    received_message_hash: Optional[str] = None
    record_hash: str = ""

    def __post_init__(self) -> None:
        """Compute the immutable canonical state hash and validate state fields."""
        if self.status == AnchorStatus.VALID_ANCHOR and self.anchor_value is None:
            raise ValueError("VALID_ANCHOR requires anchor_value")
        if self.status == AnchorStatus.VERIFICATION_FAILED and not self.received_message_hash:
            raise ValueError("VERIFICATION_FAILED requires received_message_hash")
        if not self.record_hash:
            if self.status == AnchorStatus.VERIFICATION_FAILED:
                fields = (
                    ("task_id", self.task_id),
                    ("round_index", self.round_index),
                    ("status", self.status),
                    ("received_message_hash", self.received_message_hash),
                )
            elif self.status == AnchorStatus.VALID_NO_ANCHOR:
                fields = (
                    ("task_id", self.task_id),
                    ("round_index", self.round_index),
                    ("status", self.status),
                )
            else:
                fields = (
                    ("task_id", self.task_id),
                    ("round_index", self.round_index),
                    ("status", self.status),
                    ("anchor_value", self.anchor_value),
                    ("delta_t", self.delta_t),
                    ("source_id", self.source_id),
                )
            object.__setattr__(
                self,
                "record_hash",
                canonical_hash_hex("AnchorStateRecord", fields),
            )


def compute_realized_audit_count(
    accepted_report_count: int,
    anchor_status: AnchorStatus,
    audit_ratio: float,
    audit_capacity: int,
) -> int:
    """Compute the only allowed realized audit count for a locked report set.

    Valid no-anchor and verification-failed states both produce zero audits but
    remain distinct in the supplied ``anchor_status``. Invalid budgets raise
    ``ValueError`` instead of being interpreted as an empty audit.
    """
    if accepted_report_count < 0:
        raise ValueError("accepted_report_count must be nonnegative")
    if not 0.0 <= audit_ratio <= 1.0:
        raise ValueError("audit_ratio must be in [0, 1]")
    if audit_capacity < 0:
        raise ValueError("audit_capacity must be nonnegative")
    if not isinstance(anchor_status, AnchorStatus):
        raise ValueError("anchor_status must be an AnchorStatus")
    if anchor_status != AnchorStatus.VALID_ANCHOR or accepted_report_count == 0:
        return 0
    return min(
        accepted_report_count,
        audit_capacity,
        math.ceil(audit_ratio * accepted_report_count),
    )
def encoded_json(value):
    """Serialize finite JSON deterministically; reject NaN rather than hashing ambiguous input."""
    return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()


def digest(value):
    """Return a SHA-256 identifier of a finite JSON object."""
    return hashlib.sha256(encoded_json(value)).hexdigest()


def encode(value,scale):
    """Apply A nearest-integer ties-to-even report encoding, without clipping illegal reports."""
    if not math.isfinite(value) or scale<=0: raise ValueError('Invalid encoding input')
    return round(scale*value)
def prepare_rounds(episodes, config, task):
    """Compile method-independent admission and native hash bytes, without feedback.

    Input accepts only runtime episode records. Invalid numeric inputs propagate
    through the original encoders. Returned objects contain no offline labels.
    """
    prepared = []
    marker = 'x'*64
    for t, episode in enumerate(episodes):
        pids = {i:digest(['numeric-round-pid',task,t,i,episode['selection_nonce']])[:32]
                for i in range(config['workers'])}
        accepted = {i:encode(x,config['q_y']) for i,x in enumerate(episode['reports']) if x is not None}
        accepted = {i:x for i,x in accepted.items() if config['interval'][0] <= x <= config['interval'][1]}
        order = sorted(accepted,key=pids.get)[:config['n_cap']]
        anchor = episode['anchor']
        state = AnchorStateRecord(task,t,AnchorStatus.VALID_NO_ANCHOR if anchor is None else AnchorStatus.VALID_ANCHOR,
                                  anchor_value=anchor,delta_t=config['tolerance'],source_id='external-fixture-source')
        seed_template = canonical_serialize('AuditSelectionSeed',(('task_id',task),('round_index',t),
                       ('locked_root',marker),('anchor_record_hash',state.record_hash),('future_randomness',episode['selection_nonce'])))
        seed_prefix,seed_suffix = seed_template.split(marker.encode())
        leaves=[]
        for i in order:
            report_hash = digest(['numerical-logical-report',task,t,i,accepted[i]])
            prefix = b'VIRA-LOCK'+encoded_json([task,t,pids[i],report_hash])[:-1]+b','
            leaves.append(hashlib.sha256(prefix))
        permutation_prefix = None
        suffixes=[]
        for index,i in enumerate(order):
            template=canonical_serialize('AuditPermutationKey',(('seed',marker),('index',index),('pid',pids[i])))
            prefix,suffix=template.split(marker.encode())
            if permutation_prefix is None:
                permutation_prefix=prefix
            assert prefix==permutation_prefix
            suffixes.append(suffix)
        prepared.append(dict(order=order,values=[accepted[i] for i in order],pids=pids,leaves=leaves,
                             seed_prefix=hashlib.sha256(seed_prefix),seed_suffix=seed_suffix,
                             permutation_prefix=permutation_prefix,suffixes=suffixes,
                             count=compute_realized_audit_count(len(order),state.status,config['q_audit'],config['b_cap']),
                             bits=[int(abs(accepted[i]/config['q_y']-anchor)<=config['tolerance']) if anchor is not None else None for i in order],
                             released=len(order)>=config['n_min']))
    return prepared


def execute_lock(prepared, weights):
    """Produce exactly the original Merkle root and selected identity order.

    Only cached immutable serialization is reused. Current integer weights enter
    every leaf; selection therefore remains specific to the executing method.
    """
    nodes=[]
    for identity,prefix in zip(prepared['order'],prepared['leaves']):
        leaf=prefix.copy()
        leaf.update(str(weights[identity]).encode()+b']')
        nodes.append(leaf.digest())
    if not nodes:
        root=hashlib.sha256(b'VIRA-MERKLE-EMPTY').hexdigest()
    else:
        while len(nodes)>1:
            if len(nodes)%2:
                nodes.append(nodes[-1])
            nodes=[hashlib.sha256(b'VIRA-MERKLE-NODE'+nodes[i]+nodes[i+1]).digest() for i in range(0,len(nodes),2)]
        root=nodes[0].hex()
    if not prepared['released'] or not prepared['count']:
        return root, []
    seed=prepared['seed_prefix'].copy()
    seed.update(root.encode()+prepared['seed_suffix'])
    prefix=hashlib.sha256(prepared['permutation_prefix']+seed.hexdigest().encode())
    keys=[]
    for index,suffix in enumerate(prepared['suffixes']):
        key=prefix.copy()
        key.update(suffix)
        keys.append((key.digest(),index))
    return root,[index for _,index in sorted(keys)[:prepared['count']]]


def simulate_rptd(episodes, quorum=3):
    """Apply RPTD Eqs.1-3 on centigrid reports for arbitrary n, with no reference.

    Equal initial weights and [0,100] filtering follow the existing six-person
    adapter. Exact zero cumulative residual makes subsequent estimates undefined;
    no epsilon or oracle is introduced. One aggregate per slot, no inner loop.
    """
    n=len(episodes[0]['reports'])
    weights=[1.]*n
    counts=[0]*n
    losses=[0.]*n
    undefined=False
    outputs=[]
    reasons=[]
    for episode in episodes:
        reports=episode['reports']
        if len(reports)!=n or any(x is not None and not math.isfinite(x) for x in reports):
            raise ValueError('Malformed RPTD reports')
        accepted=[i for i,x in enumerate(reports) if x is not None and 0<=x<=100]
        if undefined or len(accepted)<quorum:
            outputs.append(None)
            reasons.append('zero_cumulative_loss' if undefined else 'quorum')
            continue
        estimate=math.fsum(weights[i]*reports[i] for i in accepted)/math.fsum(weights[i] for i in accepted)
        outputs.append(estimate)
        reasons.append('released')
        for i in accepted:
            counts[i]+=1
            losses[i]+=(reports[i]-estimate)**2
            if losses[i]==0:
                undefined=True
            else:
                weights[i]=counts[i]/losses[i]
    return dict(outputs=outputs,events=[],usage=[0,0,0],switches=0,reasons=reasons)
