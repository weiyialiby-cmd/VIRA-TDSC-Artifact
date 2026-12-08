"""Four bounded development candidates and a plaintext test oracle, not formal science.

The original candidate mirrors pre-report Q_omega=1000 weights, eta=.1,
range admission, n_min=5 and q=.25/Bcap=10 future-only anchored updates.
Enhanced candidates explicitly change weighting/release and/or the estimator.
Plaintext state traces are exclusively test-oracle evidence, never MPC outputs.
"""
import math
import random
import secrets

CANDIDATES = ('original', 'evidence', 'robust', 'combined')
PUBLIC_CONFIGURATION = {'interval': [0, 100], 'report_scale': 100, 'eta': .1, 'gamma': 2, 'omega_min': .05,
                        'q': .25, 'Bcap': 10, 'n_min': 5, 'rho': .8, 'evidence_release_ratio': .2, 'winsor_half_width': 8}
PUBLIC_PRIOR = {'reliability': .5, 'actual_observations': 0, 'freshness': 1}


def validate_public_metadata(public):
    """Bind exact advertised development parameters, identity, phase and participation to the implemented circuit."""
    if set(public) != {'scope', 'seed', 'worker_handles', 'rounds', 'configuration', 'public_prior'}:
        raise ValueError('Unexpected public metadata field')
    if public['scope'] != 'ARTIFICIAL_DEVELOPMENT_ONLY' or type(public['seed']) is not int or public['seed'] not in range(9000, 9005):
        raise ValueError('Formal input prohibited')
    if public['configuration'] != PUBLIC_CONFIGURATION or public['public_prior'] != PUBLIC_PRIOR:
        raise ValueError('Advertised parameters or initial state differ from the fixed development circuit')
    if public['worker_handles'] != ['dev-worker-%d' % i for i in range(6)] or not 1 <= len(public['rounds']) <= 24:
        raise ValueError('Wrong development cohort/round count')
    for index, episode in enumerate(public['rounds']):
        if set(episode) != {'round', 'priority', 'participating', 'anchor_present'} or episode['round'] != index or sorted(episode['priority']) != list(range(6)) or len(episode['participating']) != 6 or not all(type(x) is bool for x in episode['participating']) or type(episode['anchor_present']) is not bool:
            raise ValueError('Malformed order/phase/participation metadata')


def development_fixture(seed=9000, rounds=12):
    """Create at most 24 artificial six-worker rounds for development seeds only; no file/data access."""
    if type(seed) is not int or seed not in range(9000, 9005) or type(rounds) is not int or not 1 <= rounds <= 24:
        raise ValueError('Only development seeds 9000-9004 and 1-24 rounds are permitted')
    rng = random.Random(seed)
    episodes = []
    for t in range(rounds):
        target = 50. + .2 * (t % 3)
        reports = [round(target + rng.uniform(-.7, .7), 2) for _ in range(6)]
        if t == 0:
            reports[0], reports[1] = target - 2., target + 2.  # both inclusive audit boundaries
        reports[-1] = 90. if t % 2 == 0 else round(target + .2, 2)
        if t == 2:
            reports[-1] = 105.  # range rejection is retained, not silently removed
        if t == 4:
            reports = [None] * 6  # empty denominator / quorum failure is retained
        anchor = None if t in (1, 3, 4, 5, 6) else target
        if t == 7:
            anchor = target + 4.  # declared mistaken anchor, not objective evidence of maliciousness
        priority = [(i + t) % 6 for i in range(6)]
        episodes.append({'round': t, 'reports': reports, 'anchor': anchor, 'reference': target,
                         'priority': priority, 'anchor_mistaken': t == 7})
    return {'scope': 'ARTIFICIAL_DEVELOPMENT_ONLY', 'seed': seed, 'workers': 6, 'episodes': episodes}


def private_path_fixture(seed=9000):
    """Generate private-random artificial reports/anchors; public seed is an ID, not a reconstruction seed.

    The producer retains the clear fixture as test-oracle evidence. Each compute
    party receives only a component vector and public metadata; private randomness
    is never sent. Noise crosses the audit tolerance so later bits/states are not
    already fixed by a public generator. The two intentional first-round boundary
    predicates and public initial states are known test constraints, not secrets.
    """
    if type(seed) is not int or seed not in range(9000, 9005):
        raise ValueError('Development identities only')
    rng = secrets.SystemRandom()
    fixture = development_fixture(seed, 8)
    for episode in fixture['episodes']:
        t = episode['round']; center = round(rng.uniform(46, 54), 2)
        episode['reference'] = center
        reports = [round(center + rng.uniform(-3.3, 3.3), 2) for _ in range(6)]
        reports[-1] = 90. if t % 2 == 0 else round(center + rng.uniform(-3.3, 3.3), 2)
        if t == 0:
            reports[0], reports[1] = round(center - 2, 2), round(center + 2, 2)
        if t == 2:
            reports[-1] = 105.
        if t == 4:
            reports = [None] * 6
        episode['reports'] = reports
        if episode['anchor'] is not None:
            episode['anchor'] = round(center + 4, 2) if episode['anchor_mistaken'] else center
    fixture['input_generation'] = 'Private SystemRandom; public development seed identifies execution only'
    return fixture


class CandidateState:
    """Maintain distinct reliability, observed-count and freshness under one fixed candidate."""

    def __init__(self, candidate, workers=6, quantized=True):
        """Initialize public prior .5, zero actual observations and fresh prior; refuse unknown candidates."""
        if candidate not in CANDIDATES or workers != 6:
            raise ValueError('Four predefined candidates and six fixture workers only')
        self.candidate = candidate
        self.levels = [.5] * workers
        self.observations = [0] * workers
        self.freshness = [1.] * workers
        self.ages = [0] * workers
        self.quantized = quantized

    def nominal_weights(self):
        """Return frozen-model weight map, optionally continuous for the separately declared MPC backend."""
        coefficients = [.05 + .95 * level ** 2 for level in self.levels]
        return [round(1000 * coefficient) for coefficient in coefficients] if self.quantized else coefficients

    def weights(self):
        """Use previous-round state only; enhancement changes evidence/freshness factors, not reliability itself."""
        weights = self.nominal_weights()
        if self.candidate in ('evidence', 'combined'):
            return [weight * (count + 1) / (count + 2) * fresh for weight, count, fresh in zip(weights, self.observations, self.freshness)]
        return weights

    def finish(self, reports, anchor, priority):
        """Freeze weights, admit canonical reports, aggregate, then update actual anchored observations.

        Enhanced freshness-gated nonpublication does not prevent audits when
        the original report quorum is met, permitting later evidence recovery.
        This is a deliberate change to the old publication-gated audit budget.
        Return plaintext oracle traces only. Missing/invalid reports remain failures.
        """
        if len(reports) != 6 or sorted(priority) != list(range(6)) or (anchor is not None and not math.isfinite(anchor)):
            raise ValueError('Malformed fixture dimensions, anchor or priority')
        if any(x is not None and not math.isfinite(x) for x in reports):
            raise ValueError('Nonfinite report')
        accepted = {i: round(x * 100) / 100 for i, x in enumerate(reports) if x is not None and 0 <= x <= 100}
        frozen = self.weights()
        nominal = self.nominal_weights()
        quorum = len(accepted) >= 5
        nominal_mass = sum(nominal[i] for i in accepted)
        effective_mass = sum(frozen[i] for i in accepted)
        evidence_variant = self.candidate in ('evidence', 'combined')
        released = quorum and (not evidence_variant or effective_mass >= .2 * nominal_mass)
        aggregate = None
        if released:
            values = dict(accepted)
            if self.candidate in ('robust', 'combined'):
                ordered = sorted(values.values()); center = ordered[(len(ordered) - 1) // 2]
                values = {i: max(0., min(100., max(center - 8., min(center + 8., x)))) for i, x in values.items()}
            aggregate = sum(values[i] * frozen[i] for i in accepted) / effective_mass
        budget = min(len(accepted), 10, math.ceil(.25 * len(accepted))) if quorum and anchor is not None else 0
        selected = [i for i in priority if i in accepted][:budget]
        observation_bits = {i: int(abs(accepted[i] - anchor) <= 2.) for i in selected}
        before_levels = list(self.levels)
        for i in range(6):
            if i in observation_bits:
                self.levels[i] = .9 * self.levels[i] + .1 * observation_bits[i]
                self.observations[i] += 1
                self.freshness[i] = 1.; self.ages[i] = 0
            else:
                self.freshness[i] *= .8; self.ages[i] += 1
        return {'released': released, 'aggregate': aggregate, 'accepted_count': len(accepted),
                'observations': observation_bits, 'levels_before': before_levels, 'levels_after': list(self.levels),
                'observed_count': list(self.observations), 'freshness_after': list(self.freshness), 'ages_after': list(self.ages),
                'weights_before': frozen, 'evidence_mass_ratio': effective_mass / nominal_mass if nominal_mass else None,
                'reason': 'RELEASED' if released else ('QUORUM_SHORTFALL' if not quorum else 'STALE_OR_INSUFFICIENT_EVIDENCE')}


def compare_candidates(fixture, quantized=True):
    """Run exactly four candidates on identical artificial inputs, retaining nonpublication penalties; no inference."""
    if fixture.get('scope') != 'ARTIFICIAL_DEVELOPMENT_ONLY' or fixture.get('seed') not in range(9000, 9005):
        raise ValueError('Not a development fixture')
    rows, summaries = [], []
    for name in CANDIDATES:
        state = CandidateState(name, quantized=quantized)
        candidate_rows = []
        for episode in fixture['episodes']:
            outcome = state.finish(episode['reports'], episode['anchor'], episode['priority'])
            error = abs(outcome['aggregate'] - episode['reference']) if outcome['released'] else None
            outcome.update(scope='PLAINTEXT_DEVELOPMENT_ORACLE_NOT_PROTOCOL_OUTPUT', candidate=name, seed=fixture['seed'],
                           round=episode['round'], reference=episode['reference'], absolute_error=error,
                           J1=min(error / 100., 1.) if error is not None else 1.,
                           arithmetic='current_Qomega_1000' if quantized else 'MPC_continuous_weight_reference')
            candidate_rows.append(outcome)
        count = len(candidate_rows); published = [x for x in candidate_rows if x['released']]
        summaries.append({'scope': 'DEVELOPMENT_DESCRIPTIVE_NO_INFERENCE', 'candidate': name, 'seed': fixture['seed'],
                          'rounds': count, 'released_rounds': len(published), 'CR': len(published) / count,
                          'J1': sum(x['J1'] for x in candidate_rows) / count,
                          'conditional_MAE': sum(x['absolute_error'] for x in published) / len(published) if published else None,
                          'arithmetic': candidate_rows[0]['arithmetic']})
        rows.extend(candidate_rows)
    return rows, summaries


def uniform_scale_example():
    """Show algebraic cancellation using an exact human-checkable artificial weighted mean."""
    reports, weights, scale = [0., 10., 100.], [1., 2., 3.], .1
    before = sum(x * w for x, w in zip(reports, weights)) / sum(weights)
    after = sum(x * w * scale for x, w in zip(reports, weights)) / sum(w * scale for w in weights)
    return {'reports': reports, 'weights': weights, 'scale': scale, 'before': before, 'after': after,
            'conclusion': 'Common shrinkage cancels; extra release gate changes availability, not this normalized mean'}
