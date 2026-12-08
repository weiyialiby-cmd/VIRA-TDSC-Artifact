"""RPTD same-input numerical adapter and quorum sensitivity."""
import math


class RptdSameInputRange1000:
    """Keep each valid participant's count and cumulative endogenous squared error."""

    def __init__(self):
        """Initialize six exchangeable workers with equal positive weights and no past observations."""
        self.weights = [1.]*6
        self.counts = [0]*6
        self.squared_errors = [0.]*6
        self.undefined = False

    def finish(self, reports):
        """Filter [0,1000], require three reports, aggregate then update NEXT-slot weights.

        Returns estimator/state evidence. Invalid shape or nonfinite reports raises;
        insufficient quorum is a native filtering/quorum decision. Undefined Eq.2
        is a separate numerical status, not a native protocol rejection. No files.
        """
        if len(reports)!=6 or any(x is not None and not math.isfinite(x) for x in reports):
            raise ValueError('Expected six finite reports or absent values')
        accepted=[i for i,x in enumerate(reports) if x is not None and 0<=x<=1000]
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


class QuorumRptd(RptdSameInputRange1000):
    """Expose only the local quorum parameter; retain the six-slot same-range adapter arithmetic."""

    def __init__(self, minimum_report_count):
        """Initialize original positive weights/counts/loss and validate the two fixed gates."""
        if minimum_report_count not in (2,3):raise ValueError('Expected minimum report count 2 or 3')
        super().__init__()
        self.minimum_report_count=minimum_report_count

    def finish(self,reports):
        """Apply unchanged estimate/update/undefined semantics, substituting only the quorum gate."""
        if len(reports)!=6 or any(x is not None and not math.isfinite(x) for x in reports):
            raise ValueError('Expected six finite reports or absent values')
        accepted=[i for i,x in enumerate(reports) if x is not None and 0<=x<=1000]
        before={'weights':list(self.weights),'counts':list(self.counts),'squared_errors':list(self.squared_errors)}
        reason='RELEASED'
        if len(accepted)<self.minimum_report_count:reason='QUORUM_REJECTION'
        elif self.undefined:reason='UNDEFINED_PREVIOUS_ZERO_CUMULATIVE_LOSS'
        estimate=None
        zero=[]
        if reason=='RELEASED':
            mass=math.fsum(self.weights[i] for i in accepted)
            estimate=math.fsum(self.weights[i]*reports[i] for i in accepted)/mass
            for i in accepted:
                self.counts[i]+=1
                self.squared_errors[i]+=(reports[i]-estimate)**2
                if self.squared_errors[i]==0:zero.append(i)
                else:self.weights[i]=self.counts[i]/self.squared_errors[i]
            self.undefined=bool(zero)
        return {'released':reason=='RELEASED','aggregate':estimate,'reason':reason,
                'accepted':accepted,'before':before,'after':{'weights':list(self.weights),
                'counts':list(self.counts),'squared_errors':list(self.squared_errors)},
                'undefined_next_weights':zero,'actual_audits':0}
