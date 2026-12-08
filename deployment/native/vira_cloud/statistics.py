"""Dependency-free paired-world statistics with an independent transformed-density check."""
from decimal import Decimal,localcontext
import math
import statistics


def beta_fraction(a,b,x):
    """Evaluate the incomplete-beta continued fraction with a bounded convergence criterion."""
    minimum=1e-300;qab=a+b;qap=a+1;qam=a-1;c=1.;d=1-qab*x/qap
    if abs(d)<minimum:d=minimum
    d=1/d;h=d
    for m in range(1,401):
        m2=2*m;aa=m*(b-m)*x/((qam+m2)*(a+m2));d=1+aa*d;c=1+aa/c
        if abs(d)<minimum:d=minimum
        if abs(c)<minimum:c=minimum
        d=1/d;h*=d*c;aa=-(a+m)*(qab+m)*x/((a+m2)*(qap+m2));d=1+aa*d;c=1+aa/c
        if abs(d)<minimum:d=minimum
        if abs(c)<minimum:c=minimum
        d=1/d;delta=d*c;h*=delta
        if abs(delta-1)<3e-15:return h
    raise ArithmeticError('Incomplete beta did not converge')


def regularized_beta(x,a,b):
    """Return the regularized incomplete beta using the numerically favorable tail."""
    if x==0:return 0.
    if x==1:return 1.
    factor=math.exp(math.lgamma(a+b)-math.lgamma(a)-math.lgamma(b)+a*math.log(x)+b*math.log1p(-x))
    return factor*beta_fraction(a,b,x)/a if x<(a+1)/(a+b+2) else 1-factor*beta_fraction(b,a,1-x)/b


def student_critical(probability,degrees):
    """Invert Student's CDF with bounded expanding brackets; no old family-size constant is reused."""
    if not .5<probability<1 or degrees<1:raise ValueError('Invalid Student quantile')
    lo=0.;hi=1.
    for _ in range(60):
        if 1-.5*regularized_beta(degrees/(degrees+hi*hi),degrees/2,.5)>=probability:break
        hi*=2
    else:raise ArithmeticError('Student quantile unbounded')
    for _ in range(80):
        mid=(lo+hi)/2
        if 1-.5*regularized_beta(degrees/(degrees+mid*mid),degrees/2,.5)<probability:lo=mid
        else:hi=mid
    return (lo+hi)/2


def independent_critical(probability,degrees):
    """Independently integrate a tan-transformed density with Simpson quadrature and bisection."""
    constant=math.exp(math.lgamma((degrees+1)/2)-math.lgamma(degrees/2))/math.sqrt(degrees*math.pi)

    def cdf(x):
        """Integrate on a bounded angular interval, including small-df large-quantile fixtures."""
        steps=16384;width=math.atan(x)/steps;terms=[]
        for i in range(steps+1):
            angle=i*width;value=constant*(1+math.tan(angle)**2/degrees)**(-(degrees+1)/2)/math.cos(angle)**2
            terms.append(value*(1 if i in (0,steps) else 4 if i%2 else 2))
        return .5+math.fsum(terms)*width/3
    lo=0.;hi=1.
    while cdf(hi)<probability:
        hi*=2
        if hi>2**30:raise ArithmeticError('Integrated Student quantile unbounded')
    for _ in range(50):
        middle=(lo+hi)/2
        if cdf(middle)<probability:lo=middle
        else:hi=middle
    return (lo+hi)/2


def paired(left,right,critical):
    """Compute equal-world differences; relative improvement is absent for an exactly zero control."""
    if len(left)!=len(right) or len(left)<2:raise ValueError('Incomplete paired worlds')
    differences=[a-b for a,b in zip(left,right)];mean=statistics.mean(differences);half=critical*statistics.stdev(differences)/math.sqrt(len(left));control=statistics.mean(right)
    return dict(difference=mean,absolute_difference=abs(mean),lower=mean-half,upper=mean+half,improvement_percent=None if control==0 else -100*mean/control)


def independent_interval(left,right,critical):
    """Recompute variance and mean through Decimal arithmetic for final verification."""
    with localcontext() as context:
        context.prec=50;values=[Decimal.from_float(a-b) for a,b in zip(left,right)];count=Decimal(len(values));mean=sum(values)/count
        se=(sum((value-mean)**2 for value in values)/(count-1)/count).sqrt()
        return dict(difference=float(mean),lower=float(mean)-critical*float(se),upper=float(mean)+critical*float(se))
