"""RPTD/DynaTD plaintext estimator, Liu et al. 2022 pp.4,6 Eqs.(1)-(3).

This is the specified continuous numerical function with common initial weights,
not the paper's functional-encryption protocol or untrusted-client weight defense.
No anchor or offline evaluator reference is accepted. Undefined zero cumulative
loss blocks the next estimator instead of silently inventing an epsilon.
"""
import math


class RptdPlaintext:
    """Keep each valid participant's count and cumulative endogenous squared error."""

    def __init__(self):
        """Initialize six exchangeable workers with equal positive weights and no past observations."""
        self.weights = [1.]*6
        self.counts = [0]*6
        self.squared_errors = [0.]*6
        self.undefined = False

    def finish(self, reports):
        """Filter [0,100], require three reports, aggregate then update NEXT-slot weights.

        Returns estimator/state evidence. Invalid shape or nonfinite reports raises;
        insufficient quorum is a native filtering/quorum decision. Undefined Eq.2
        is a separate numerical status, not a native protocol rejection. No files.
        """
        if len(reports)!=6 or any(x is not None and not math.isfinite(x) for x in reports):
            raise ValueError('Expected six finite reports or absent values')
        accepted=[i for i,x in enumerate(reports) if x is not None and 0<=x<=100]
        before={'weights':list(self.weights),'counts':list(self.counts),'squared_errors':list(self.squared_errors)}
        reason='RELEASED'
        if len(accepted)<3: reason='QUORUM_REJECTION'
        elif self.undefined: reason='UNDEFINED_PREVIOUS_ZERO_CUMULATIVE_LOSS'
        estimate=None
        zero=[]
        if reason=='RELEASED':
            mass=math.fsum(self.weights[i] for i in accepted)
            estimate=math.fsum(self.weights[i]*reports[i] for i in accepted)/mass
            for i in accepted:
                self.counts[i]+=1
                self.squared_errors[i]+= (reports[i]-estimate)**2
                if self.squared_errors[i]==0:zero.append(i)
                else:self.weights[i]=self.counts[i]/self.squared_errors[i]
            self.undefined=bool(zero)
        return {'released':reason=='RELEASED','aggregate':estimate,'reason':reason,
                'accepted':accepted,'before':before,'after':{'weights':list(self.weights),
                'counts':list(self.counts),'squared_errors':list(self.squared_errors)},
                'undefined_next_weights':zero,'actual_audits':0}
