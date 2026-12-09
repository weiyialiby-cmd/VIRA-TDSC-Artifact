"""Estimate paired uncertainty separately over audit seeds and over calendar days or weeks."""

from datetime import datetime, timedelta
from functools import lru_cache
import math
from statistics import fmean, stdev

import numpy as np
import pandas as pd

from field_protocol import CONTROL_METHODS, METHODS, RESULTS, require
from native.vira_cloud.statistics import student_critical
from summarize_replay_metrics import SCENARIO, archive_frame

CONTRASTS = (
    ("BinaryHold","Equal"), ("History","Equal"), ("History","BetaHalf"), ("BinaryHold","RPTD"),
    ("History","Beta11"), ("Beta11","Equal"), ("BetaHalf","Equal"), ("History","BinaryHold"),
    ("GradedHold","BinaryHold"), ("BinaryHold","BetaHalf"),
)
BOOTSTRAP_DRAWS = 10000
BOOTSTRAP_SEED = 20261209
TIE_TOLERANCE = 1e-12


@lru_cache(maxsize=16)
def resampling_counts(units):
    """Draw complete paired blocks with replacement; reuse identical resamples for all matched methods."""
    rng = np.random.default_rng(np.random.SeedSequence([BOOTSTRAP_SEED, units]))
    # Multinomial counts are the multiplicities of B uniform draws from B whole blocks.
    counts = rng.multinomial(units, np.full(units, 1/units), size=BOOTSTRAP_DRAWS)
    return counts.astype(float)


@lru_cache(maxsize=256)
def critical_95(units):
    """Return the two-sided marginal Student critical value for the independent sampling units."""
    return student_critical(.975, units-1)


def paired_summary(differences, *, bootstrap):
    """Summarize left-minus-right paired errors, leaving interval fields empty with fewer than two units."""
    values = np.asarray(differences, dtype=float)
    require(np.isfinite(values).all(), "Nonfinite paired difference")
    n = len(values)
    mean = fmean(values) if n else None
    wins = int((values < -TIE_TOLERANCE).sum())
    losses = int((values > TIE_TOLERANCE).sum())
    result = dict(units=n, difference=mean, t_lower=None, t_upper=None, bootstrap_lower=None, bootstrap_upper=None,
                  wins=wins, ties=n-wins-losses, losses=losses)
    if n >= 2:
        margin = critical_95(n)*stdev(values)/math.sqrt(n)
        result.update(t_lower=mean-margin, t_upper=mean+margin)
        if bootstrap:
            # Vector multiplication sums the entire paired difference of every sampled calendar block.
            boot = np.einsum("ij,j->i", resampling_counts(n), values, optimize=False)/n
            lower, upper = np.quantile(boot, [.025,.975], method="linear")
            result.update(bootstrap_lower=float(lower), bootstrap_upper=float(upper))
    return result


def calendar_block_maes(hourly, methods, grain):
    """Average seed-expected hourly errors in nonempty natural days or Monday-start weeks on the source clock."""
    require(grain in ("day","week"), "Unknown calendar unit")
    observed = hourly.loc[hourly["seeds_scored"] == 32].copy()
    dates = [datetime.fromisoformat(stamp).date() for stamp in observed["timestamp"]]
    if grain == "week":
        dates = [d-timedelta(days=d.weekday()) for d in dates]
    observed["block_start"] = [d.isoformat() for d in dates]
    cols = ["ae_"+m for m in methods]
    grouped = observed.groupby("block_start", sort=True)
    result = grouped[cols].mean()
    result.insert(0, "scored_hours", grouped.size())
    return result.reset_index()


def calculate_seed_intervals(seed_metrics):
    """Pair methods within the exact same site seed and common scored-hour slice."""
    records = []
    for key, group in seed_metrics.groupby(SCENARIO+["slice"], sort=False):
        values = group.pivot(index="seed_index", columns="method", values="common_mae")
        require(values.index.tolist() == list(range(32)), "Incomplete paired seed series")
        for a, b in CONTRASTS:
            if a not in values or b not in values:
                continue
            differences = (values[a]-values[b]).dropna()
            require(len(differences) in (0,32), "Partially missing seed support")
            records.append(dict(**dict(zip(SCENARIO+["slice"],key)), left=a, right=b,
                                **paired_summary(differences, bootstrap=False)))
    return pd.DataFrame(records)


def calculate_period_intervals(hourly):
    """Retain paired block MAEs, differences, two interval types and the sign counts for each comparison."""
    block_frames, contrasts = [], []
    for key, group in hourly.groupby(SCENARIO, sort=False):
        settings = dict(zip(SCENARIO, key))
        methods = CONTROL_METHODS if settings["panel"] == "control" else METHODS
        masks = ["all","recovered_partial","original_sync"] if settings["panel"] in ("independent","paired") else ["all"]
        for name in masks:
            subset = group.loc[group["in_"+name] == 1]
            for grain in ("day","week"):
                blocks = calendar_block_maes(subset, methods, grain)
                tags = dict(**settings, slice=name, grain=grain)
                for a, b in CONTRASTS:
                    if a not in methods or b not in methods:
                        continue
                    diff = blocks["ae_"+a]-blocks["ae_"+b]
                    blocks["diff_"+a+"_minus_"+b] = diff
                    contrasts.append(dict(**tags, left=a, right=b, scored_hours=int(blocks["scored_hours"].sum()),
                                          **paired_summary(diff, bootstrap=True)))
                if not blocks.empty:
                    block_frames.append(blocks.assign(**tags))
    return pd.concat(block_frames, ignore_index=True), pd.DataFrame(contrasts)


if __name__ == "__main__":
    seeds = pd.read_csv(RESULTS/"seed_metrics.csv.gz", float_precision="round_trip")
    hours = pd.read_csv(RESULTS/"hourly_seed_expectations.csv.gz", float_precision="round_trip")
    seed_intervals = calculate_seed_intervals(seeds)
    blocks, period_intervals = calculate_period_intervals(hours)
    archive_frame(seed_intervals, RESULTS/"seed_contrasts.csv")
    archive_frame(blocks, RESULTS/"block_metrics.csv.gz")
    archive_frame(period_intervals, RESULTS/"block_contrasts.csv")
    print(f"{len(seed_intervals)} seed contrasts, {len(blocks)} scored period rows, {len(period_intervals)} period contrasts")
