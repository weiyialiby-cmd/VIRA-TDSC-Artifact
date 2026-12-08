"""Independent A arithmetic oracle and explicit record-binding utilities.

The oracle never calls the protected result generator or B arithmetic. Merkle and
anchor utilities are shared wire-contract helpers, not independent proof evidence.
"""
import hashlib
import json
import math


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


def coefficients(state,config,method):
    """Compute independent authorized A coefficients; Equal uses the legal neutral initial state."""
    if method not in ('A-History','A-Equal'): raise ValueError('Unknown A method')
    if any(not 0<=r<=1 for r in state): raise ValueError('Invalid state')
    scores=state if method=='A-History' else [config['initial_reputation']]*len(state)
    weights=[round(config['q_omega']*(config['omega_min']+(1-config['omega_min'])*r**config['gamma'])) for r in scores]
    if min(weights)<1: raise ValueError('Nonpositive authorized coefficient')
    return weights


def audit_bit(integer,anchor,scale,tolerance):
    """Evaluate the canonical A report against its anchor; no B anchor quantization or transform."""
    return int(abs(integer/scale-anchor)<=tolerance)


def checked_anchor(value,received_tolerance,frozen_tolerance):
    """Enforce the frozen tolerance on a received anchor; mismatches fail before selection."""
    if received_tolerance!=frozen_tolerance: raise ValueError('Frozen anchor tolerance mismatch')
    if value is not None and not math.isfinite(value): raise ValueError('Nonfinite anchor')
    return value


def lock_root(task,round_index,records):
    """Bind ordered PID/report/weight leaves by a domain-separated SHA-256 Merkle tree.

    Records are (PID, full report-record digest, frozen integer weight). Odd final
    nodes are duplicated; the empty tree has a separate domain. No plaintext enters
    the protected path's leaves. This instantiates Eqs. lock_leaf and lock_root.
    """
    ordered=sorted(records)
    if len({r[0] for r in ordered})!=len(ordered): raise ValueError('Duplicate lock PID')
    nodes=[hashlib.sha256(b'VIRA-LOCK'+encoded_json([task,round_index,*r])).digest() for r in ordered]
    if not nodes: return hashlib.sha256(b'VIRA-MERKLE-EMPTY').hexdigest()
    while len(nodes)>1:
        if len(nodes)%2: nodes.append(nodes[-1])
        nodes=[hashlib.sha256(b'VIRA-MERKLE-NODE'+nodes[i]+nodes[i+1]).digest() for i in range(0,len(nodes),2)]
    return nodes[0].hex()


def reference_round(state,counts,submissions,anchor,selected,config,method,accepted_order=None):
    """Independently evaluate one A round using externally specified actual audit identities.

    Submissions contain (worker, encoded integer); invalid and duplicate entries
    are refused. Optional accepted_order models the public PID cap order. Returns
    a new state; never mutates inputs. Selection is separately checked, not assumed
    to be an independent oracle. Missing anchor/incomplete rounds cannot update.
    """
    weights=coefficients(state,config,method); accepted={}; rejected=[]
    for worker,value in submissions:
        if worker in accepted or type(value)is not int or not config['interval'][0]<=value<=config['interval'][1]:
            rejected.append([worker,value]);continue
        accepted[worker]=value
    order=sorted(accepted) if accepted_order is None else accepted_order
    accepted={i:accepted[i] for i in order[:config['n_cap']]}
    released=len(accepted)>=config['n_min']
    numerator=sum(weights[i]*v for i,v in accepted.items()) if released else None
    denominator=sum(weights[i] for i in accepted) if released else None
    after=list(state); next_counts=list(counts); bits=[]
    if released and anchor is not None:
        if len(set(selected))!=len(selected) or not set(selected)<=set(accepted): raise ValueError('Invalid selection')
        for i in selected:
            bit=audit_bit(accepted[i],anchor,config['q_y'],config['tolerance']);bits.append(bit)
            after[i]=(1-config['eta'])*state[i]+config['eta']*bit;next_counts[i]+=1
    elif selected: raise ValueError('Observation without release or anchor')
    return dict(frozen=weights,accepted=list(accepted),rejected=rejected,released=released,
        numerator=numerator,denominator=denominator,
        aggregate=numerator/(config['q_y']*denominator) if released else None,
        after=after,counts_after=next_counts,bits=bits)
