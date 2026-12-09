"""Reproduce the CAIRSENSE daily History--Jeffreys contrast by observed reference-threshold crossings."""

import json
from fractions import Fraction
from statistics import fmean

import pandas as pd

from field_protocol import RESULTS, SITES, load_hours, require


def summarize_crossing_days():
    """Join Stage B quorum-two daily MAEs to adjacent scored hours where a device changes tolerance status."""
    previous = {}
    crossings = set()
    above_tolerance = set()
    for hour in load_hours("cairsense"):
        if hour["reference"] is None:
            continue
        reference = float(Fraction(hour["reference"]))
        offered = [(i,round(100*float(Fraction(v)))) for i,v in enumerate(hour["independent"]) if v is not None]
        admitted = [(i,v) for i,v in offered if 0<=v<=10000]
        if len(admitted)<2:
            continue
        index,day=hour["evaluation_hour"],hour["timestamp"][:10]
        for device,value in admitted:
            high=abs(value/100-reference)>SITES["cairsense"][3]
            if high:
                above_tolerance.add(day)
            if device in previous:
                prior_index,prior_high=previous[device]
                if prior_index+1==index and high!=prior_high:
                    crossings.add(day)
            previous[device]=(index,high)
    blocks=pd.read_csv(RESULTS/"block_metrics.csv.gz",float_precision="round_trip")
    days=blocks[(blocks.site=="cairsense")&(blocks.panel=="independent")&(blocks.stage=="B")&
                (blocks.quorum==2)&(blocks["slice"]=="all")&(blocks.grain=="day")].set_index("block_start")
    delta=days.ae_History-days.ae_BetaHalf
    require(days.index.is_unique and crossings.issubset(days.index) and crossings==above_tolerance,
            "Unexpected daily support or tolerance classification")
    crossing=delta[delta.index.isin(crossings)]
    remaining=delta[~delta.index.isin(crossings)]
    return dict(scored_days=len(days),history_wins=int((delta < -1e-12).sum()),
                days_with_crossing=len(crossing),mean_on_crossing_days=fmean(crossing),
                other_days=len(remaining),mean_on_other_days=fmean(remaining))


if __name__=="__main__":
    print(json.dumps(summarize_crossing_days(),indent=2))
