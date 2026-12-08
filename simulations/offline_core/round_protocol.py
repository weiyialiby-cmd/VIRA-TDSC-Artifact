"""Bounded development contract, message stages and exact integer reference.

This is the newly defined B integer-fixed reference, not old Qomega=1000.
It keeps the previous mathematical parameters but explicitly rounds internal
state/weight operations. The MPC circuit uses these identical integer rules.
No original scientific program, registration or result is read or changed.
"""
from decimal import Decimal
from .joint_numeric import CANDIDATES

# New history-ablation controls; legacy four-candidate studies retain their original list.
ROUND_CANDIDATES = tuple(CANDIDATES) + ('equal_mean', 'equal_robust')

CONTRACT = {'name': 'development_integer_fixed_round', 'version': 1,
            'state_scale': 2**20, 'report_scale': 100, 'output_scale': 10**6,
            'rounding': 'nonnegative_half_up_each_defined_integer_operation',
            'input_grid': 'exact_centigrid', 'max_rounds': 24,
            'eta': '1/10', 'gamma': 2, 'omega_min': '1/20',
            'rho': '4/5', 'evidence_release_ratio': '1/5',
            'q': '1/4', 'Bcap': 10, 'n_min': 5, 'winsor_half_width': 800,
            'SecInt_bits': 64, 'statistical_security_bits': 30}


def encode_report(value):
    """Encode finite exact centigrid input; keep out-of-range integers for private rejection."""
    scaled = Decimal(str(value)) * 100
    if not scaled.is_finite() or scaled != scaled.to_integral_value() or not -10000 <= scaled <= 20000:
        raise ValueError('Finite bounded centigrid artificial input required')
    return int(scaled)


def round_half_up(numerator, denominator):
    """Round a nonnegative rational to nearest integer, resolving ties upwards."""
    return (2 * numerator + denominator) // (2 * denominator)


class RoundBinding:
    """One round's allowed receive sequence; never permits replacement after locking."""

    def __init__(self, task, round_index, approved_study=False):
        """Bind a bounded development task, or a study task after its dedicated approval was validated."""
        if not isinstance(task, str) or not (task.startswith('dev-round-') or approved_study and task.startswith('study-round-')) or type(round_index) is not int or not 0 <= round_index < 24:
            raise ValueError('Bounded development identity required')
        self.task, self.round_index, self.position = task, round_index, 0

    def accept(self, phase, round_index, source):
        """Advance exactly one authenticated-by-harness stage or reject mismatch without changing state."""
        expected = [('reports', 'report-providers'), ('lock', 'coordinator'),
                    ('anchor', 'anchor-provider'), ('selection', 'selection-provider')]
        if self.position >= len(expected) or (phase, source) != expected[self.position] or round_index != self.round_index:
            raise ValueError('Stage, round or source mismatch; locked reports cannot be replaced')
        self.position += 1


def validate_checkpoint(saved, task, candidate, next_round, party, prime):
    """Validate one party's local field shares; missing/stale data never creates a fresh prior."""
    expected = {'schema': 1, 'task': task, 'candidate': candidate, 'next_round': next_round,
                'party': party, 'contract': CONTRACT, 'prime': prime}
    if not isinstance(saved, dict) or set(saved) != set(expected) | {'shares'} or any(saved[k] != v for k, v in expected.items()):
        raise ValueError('Missing or incompatible checkpoint identity/version/round')
    if len(saved['shares']) != 24 or any(type(x) is not int or not 0 <= x < prime for x in saved['shares']):
        raise ValueError('Malformed local secret shares')


class FixedReference:
    """Exact B reference including explicit intermediate rounding; plaintext test oracle only."""

    def __init__(self, candidate, evidence_factor=None, evidence_gate=None, audit_tolerance_centigrid=200):
        """Select B semantics with a frozen audit tolerance; legacy default remains two units.

        Review calibration may supply a nonnegative integer centigrid tolerance.
        This changes the declared calibration configuration, not old results or
        the rounding/state update rule. Invalid tolerance fails before state creation.
        """
        if type(audit_tolerance_centigrid) is not int or not 0 <= audit_tolerance_centigrid <= 30000:
            raise ValueError('Invalid frozen audit tolerance')
        self.audit_tolerance_centigrid = audit_tolerance_centigrid
        if candidate not in ROUND_CANDIDATES:
            raise ValueError('Unknown candidate')
        if candidate in ('equal_mean','equal_robust') and (evidence_factor or evidence_gate):
            raise ValueError('Equal ablations cannot use evidence factors or gates')
        self.candidate = candidate
        enhanced = candidate in ('evidence', 'combined')
        self.evidence_factor = enhanced if evidence_factor is None else evidence_factor
        self.evidence_gate = enhanced if evidence_gate is None else evidence_gate
        scale = CONTRACT['state_scale']
        self.state = {'r': [scale // 2] * 6, 'e': [0] * 6, 'f': [scale] * 6, 'age': [0] * 6}

    def weights(self):
        """Freeze contract weights; new equal controls return constant S and ignore the matched audit state."""
        scale = CONTRACT['state_scale']; state = self.state
        if self.candidate in ('equal_mean','equal_robust'):
            return [scale]*6, [scale]*6
        nominal = [round_half_up(scale * scale + 19 * r * r, 20 * scale) for r in state['r']]
        if not self.evidence_factor:
            return nominal, list(nominal)
        factors = [round_half_up(scale * (e + 1), e + 2) for e in state['e']]
        effective = [round_half_up(round_half_up(w * c, scale) * f, scale)
                     for w, c, f in zip(nominal, factors, state['f'])]
        return nominal, effective

    def finish(self, reports, anchor, priority):
        """Aggregate and audit locked inputs; equal controls share the identical transform and audit/update path."""
        if len(reports) != 6 or sorted(priority) != list(range(6)):
            raise ValueError('Wrong cohort or selection')
        encoded = [None if x is None else encode_report(x) for x in reports]
        anchor = None if anchor is None else encode_report(anchor)
        accepted = {i: x for i, x in enumerate(encoded) if x is not None and 0 <= x <= 10000}
        nominal, weights = self.weights()
        mass = sum(weights[i] for i in accepted); nominal_mass = sum(nominal[i] for i in accepted)
        quorum = len(accepted) >= 5
        released = quorum and mass > 0 and (not self.evidence_gate or 5 * mass >= nominal_mass)
        values = dict(accepted)
        if self.candidate in ('robust', 'combined', 'equal_robust') and accepted:
            ordered = sorted(accepted.values()); median = ordered[(len(ordered) - 1) // 2]
            values = {i: max(0, min(10000, max(median - 800, min(median + 800, x)))) for i, x in accepted.items()}
        aggregate_integer = round_half_up(sum(values[i] * weights[i] for i in accepted) * 10000, mass) if released else None
        bits = {}
        if quorum and anchor is not None:
            quota = min(len(accepted), 10, (len(accepted) + 3) // 4)
            bits = {i: int(abs(accepted[i] - anchor) <= self.audit_tolerance_centigrid) for i in [i for i in priority if i in accepted][:quota]}
        scale = CONTRACT['state_scale']
        for i in range(6):
            if i in bits:
                self.state['r'][i] = round_half_up(9 * self.state['r'][i] + scale * bits[i], 10)
                self.state['e'][i] += 1; self.state['f'][i] = scale; self.state['age'][i] = 0
            else:
                self.state['f'][i] = round_half_up(4 * self.state['f'][i], 5)
                self.state['age'][i] += 1
        return {'released': bool(released), 'aggregate_integer': aggregate_integer,
                'aggregate': aggregate_integer / 10**6 if released else None,
                'accepted_count': len(accepted), 'audit_bits': bits,
                'mass': mass, 'nominal_mass': nominal_mass,
                'reason': 'RELEASED' if released else ('QUORUM_SHORTFALL' if not quorum else ('ZERO_EFFECTIVE_MASS' if mass == 0 else 'EVIDENCE_GATE'))}
