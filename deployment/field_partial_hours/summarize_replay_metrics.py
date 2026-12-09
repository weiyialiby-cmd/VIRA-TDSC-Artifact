"""Compute publication, common- and own-hour errors from every seed; retain 32-seed hourly expectations."""

from statistics import fmean

import numpy as np
import pandas as pd

from field_protocol import (BINARY_METHODS, CONTROL_METHODS, DATA, METHODS, RESULTS, SITES,
                            archived_seeds, archive_text, load_hours, require, write_rows)

SCENARIO = ["site", "panel", "configuration", "quorum", "rptd_quorum", "stage"]
GROUP = SCENARIO[1:]


def hour_slices(rows, panel):
    """Define time masks before R5 and quorum, preserving a single denominator across both gates."""
    masks = {"all": np.ones(len(rows), dtype=bool)}
    if panel in ("independent", "paired"):
        original = np.asarray([r["joint_minutes"] >= 45 for r in rows])
        count = np.asarray([sum(v is not None for v in r[panel]) for r in rows])
        masks["recovered_partial"] = ~original & (count >= 2) & (count <= 5)
        masks["original_sync"] = original
    return masks


def archive_frame(frame, path):
    """Write a data frame with round-trippable floats and blank missing numeric fields."""
    with archive_text(path) as stream:
        frame.to_csv(stream, index=False, lineterminator="\n")


def audit_counts(frame, methods, stage, warmup):
    """Enforce the post-publication schedule, available reference, budget and Stage A identity/bit stream."""
    t = frame["evaluation_hour"].to_numpy() + warmup
    count = frame["admitted"].to_numpy()
    permitted = ((t % 4 == 0) & frame["reference"].notna().to_numpy()
                 & (count >= frame["quorum"].iloc[0]))
    expected = np.where(permitted, np.minimum(2, np.ceil(.67*count)), 0)
    events = frame["audit_Equal"].fillna("")
    totals = {}
    for name in methods:
        if name == "RPTD":
            totals[name] = np.zeros(len(t), dtype=int)
            continue
        receipts = frame["audit_"+name].fillna("")
        lengths = (receipts.str.count(r"\|") + receipts.ne("").astype(int)).to_numpy(dtype=int)
        require(np.array_equal(lengths, expected), f"Receipt count, calendar or reference violation: {name}")
        if stage == "A" and name in BINARY_METHODS:
            require(receipts.equals(events), f"Shared IDs/bits differ: {name}")
        if stage == "A" and name == "GradedHold":
            require(receipts.str.replace(r":[0-4](?=\||$)", "", regex=True).equals(
                    events.str.replace(r":[0-4](?=\||$)", "", regex=True)), "Shared graded identities/bits differ")
        totals[name] = lengths
    return totals


def optional_mean(values):
    """Return the correctly summed mean on observed support or a missing value for an empty slice."""
    return fmean(values) if len(values) else None


def summarize_site(site):
    """Verify 32 full calendars and reduce their raw releases to seed metrics and expected absolute errors."""
    _, warmup, planned, _, _ = SITES[site]
    new_hours = load_hours(site)
    stamps = [r["timestamp"] for r in new_hours]
    evaluation = new_hours[warmup:]
    panels = ["publisher"] if site == "epa_nc" else ["control", "independent", "paired"]
    slices = {p: hour_slices(evaluation, p) for p in panels}
    seed_metrics, sums_by_scenario = [], {}
    for index, seed in enumerate(archived_seeds(site)):
        path = DATA / "traces" / site / f"seed_{index:02}.csv.gz"
        frame = pd.read_csv(path, float_precision="round_trip")
        seen = set()
        for key, group in frame.groupby(GROUP, sort=False):
            panel, configuration, quorum, rq, stage = key
            seen.add(key)
            require(group["timestamp"].tolist() == stamps and np.array_equal(group["evaluation_hour"], np.arange(-warmup, planned)),
                    f"Clock mismatch in {path.name}/{key}")
            methods = CONTROL_METHODS if panel == "control" else METHODS
            receipts = audit_counts(group, methods, stage, warmup)
            group = group.iloc[warmup:]
            pub = group[["release_"+m for m in methods]].to_numpy(dtype=float)
            reference = group["reference"].to_numpy(dtype=float)
            available = np.isfinite(pub)
            score_mask = np.isfinite(reference)
            common = score_mask & available.all(axis=1)
            errors = np.abs(pub - reference[:, None])
            adc = group["admitted"].to_numpy()
            for j, m in enumerate(methods):
                gate = rq if m == "RPTD" else quorum
                require(not np.any(available[:, j] & (adc < gate)), f"Release below quorum: {site}/{key}/{m}")
                if m != "RPTD":
                    require(np.array_equal(available[:, j], adc >= gate), f"Incorrect publish gate: {site}/{key}/{m}")
            if key not in sums_by_scenario:
                sums_by_scenario[key] = dict(errors=np.zeros_like(errors), common=common.copy(), methods=methods)
            totals = sums_by_scenario[key]
            require(np.array_equal(common, totals["common"]), f"Variable common support across seeds: {key}")
            totals["errors"][common] += errors[common]
            setting = dict(zip(SCENARIO, (site, *key)))
            for name, mask in slices[panel].items():
                selected = mask & common
                n = int(mask.sum())
                for j, method in enumerate(methods):
                    own = mask & score_mask & available[:, j]
                    published = int((mask & available[:, j]).sum())
                    seed_metrics.append(dict(**setting, slice=name, seed_index=index, seed=seed, method=method,
                        planned_hours=planned, slice_hours=n, published=published, publication_rate=published/n if n else None,
                        published_over_planned=published/planned, common_hours=int(selected.sum()), common_mae=optional_mean(errors[selected, j]),
                        own_scored_hours=int(own.sum()), own_mae=optional_mean(errors[own, j]),
                        offered_reports=int(group["qualified"].to_numpy()[mask].sum()),
                        r5_rejected=int(group["r5_rejected"].to_numpy()[mask].sum()),
                        completed_audits=int(receipts[method][warmup:][mask].sum()),
                        rptd_undefined=int((mask & group["rptd_reason"].str.startswith("UNDEFINED").to_numpy()).sum())))
        expected = {(p, "uniform", q, q, s) for p in panels for q in (2,3)
                    for s in (("B",) if p == "control" else ("A","B"))}
        if site != "epa_nc":
            expected.add(("control", "table4", 2, 3, "B"))
        require(seen == expected, f"Missing or unexpected scenarios: {site}/{index}")
    hour_frames = []
    for key, totals in sums_by_scenario.items():
        panel = key[0]
        out = pd.DataFrame(dict(evaluation_hour=np.arange(planned), timestamp=stamps[warmup:],
                                seeds_scored=totals["common"].astype(int)*32))
        for col, value in zip(SCENARIO, (site, *key)):
            out[col] = value
        for name, mask in slices[panel].items():
            out["in_"+name] = mask.astype(int)
        for j, method in enumerate(totals["methods"]):
            out["ae_"+method] = np.where(totals["common"], totals["errors"][:, j]/32, np.nan)
        hour_frames.append(out)
    return pd.DataFrame(seed_metrics), pd.concat(hour_frames, ignore_index=True)


def reduce_seed_metrics(seeds):
    """Summarize seed MAEs with equal seed weights and check every deterministic denominator."""
    keys = SCENARIO + ["slice", "method"]
    groups = seeds.groupby(keys, sort=False, dropna=False)
    constant = ["planned_hours", "slice_hours", "published", "publication_rate", "published_over_planned",
                "common_hours", "own_scored_hours", "offered_reports", "r5_rejected", "completed_audits", "rptd_undefined"]
    require((groups.size() == 32).all() and (groups[constant].nunique(dropna=False) == 1).all().all(),
            "Incomplete seed pairing or inconsistent publication/count denominator")
    return groups.agg({**{k:"first" for k in constant}, "common_mae":"mean", "own_mae":"mean"}).reset_index()


def minute_sensitivity(hourly, main_metrics):
    """Compare both aggregation rules using their own supports and an identical set of reference hours."""
    output = []
    for (site, q, stage), frame in hourly[hourly["panel"].isin(["independent", "paired"])].groupby(["site","quorum","stage"]):
        own = frame[frame["panel"] == "independent"].set_index("timestamp")
        pair = frame[frame["panel"] == "paired"].set_index("timestamp")
        common = own["seeds_scored"].eq(32) & pair["seeds_scored"].eq(32)
        selected = main_metrics[(main_metrics["site"] == site) & (main_metrics["quorum"] == q) &
                                (main_metrics["stage"] == stage) & (main_metrics["slice"] == "all") &
                                main_metrics["panel"].isin(["independent","paired"])].set_index(["panel","method"])
        require(selected.index.is_unique, "Duplicate minute-sensitivity scenario")
        for method in METHODS:
            col = "ae_"+method
            a, b = selected.loc[("independent",method)], selected.loc[("paired",method)]
            output.append(dict(site=site, quorum=q, stage=stage, method=method,
                independent_published=int(a.published), paired_published=int(b.published),
                independent_scored=int(a.common_hours), paired_scored=int(b.common_hours),
                independent_own_support_mae=a.common_mae, paired_own_support_mae=b.common_mae,
                matched_scored_hours=int(common.sum()), independent_matched_mae=fmean(own.loc[common,col]),
                paired_matched_mae=fmean(pair.loc[common,col]),
                paired_minus_independent=fmean(pair.loc[common,col] - own.loc[common,col])))
    return output


if __name__ == "__main__":
    seed_frames, hourly_frames = [], []
    for site_key in SITES:
        seeds, hourly = summarize_site(site_key)
        seed_frames.append(seeds)
        hourly_frames.append(hourly)
        print(f"{site_key}: raw schedules, paired receipts and seed metrics checked", flush=True)
    seeds = pd.concat(seed_frames, ignore_index=True)
    hourly = pd.concat(hourly_frames, ignore_index=True)
    summary = reduce_seed_metrics(seeds)
    archive_frame(seeds, RESULTS / "seed_metrics.csv.gz")
    archive_frame(hourly, RESULTS / "hourly_seed_expectations.csv.gz")
    archive_frame(summary, RESULTS / "method_metrics.csv")
    write_rows(RESULTS / "minute_sensitivity.csv", minute_sensitivity(hourly, summary))
