"""Rebuild hourly field inputs from retained publisher data, verifying the frozen synchronous series."""

import argparse
import io
from datetime import datetime, timedelta, timezone
from fractions import Fraction
import json
from pathlib import Path
from zipfile import ZipFile
import xml.etree.ElementTree as ET

from field_protocol import (ARTIFACT, CONTROL_RESULTS, DATA, HERE, SITES,
                            archive_text, digest_file, load_hours, require, write_rows)
from native import raw_schema as schema
from native.data import MANIFEST, verify_prepared_value
from native.vira_cloud.wire import encode
from prepare_inputs import (VerifiedZipMember, prepare_cairsense, prepare_epa, prepare_senseur,
                            read_verified, senseur_member_records)

def check_source_seal():
    """Verify the pinned native implementation and the historical Table 4, EPA and drift evidence."""
    sealed = json.loads((DATA/"source_sha256.json").read_bytes())
    for key, digest in sealed.items():
        if key.startswith("artifact/"):
            require(digest_file(ARTIFACT/key.removeprefix("artifact/"))==digest, f"Frozen source changed: {key}")
    for name in ("deployment_audit_seed_mae.csv","deployment_range_seed_metrics.json","deployment_table_rows.tex",
                 "epa_audit_seed_mae.csv","epa_quorum_table_rows.tex","deployment_m3_rows.tex"):
        path=HERE/"control"/name if name=="deployment_m3_rows.tex" else CONTROL_RESULTS/name
        require(digest_file(path)==sealed["repo/VIRA_TDSC_rewritten/scripts/"+name], f"Control changed: {name}")


def eligible_mean(values):
    """Serialize the exact mean of all qualifying minutes, returning null below 45."""
    return str(sum(values, Fraction()) / len(values)) if len(values) >= 45 else None


def summarize_minutes(minutes, workers):
    """Aggregate one clock hour without imputation. Each device and the reference independently
    require 45 unique valid minutes. The paired sensitivity averages both on their intersection.
    The control uses the same all-device-plus-reference intersection for every column.
    """
    own = [[] for _ in range(workers)]
    paired = [[] for _ in range(workers)]
    paired_refs = [[] for _ in range(workers)]
    references, joint_refs = [], []
    joint = [[] for _ in range(workers)]
    require(len(minutes) <= 60, "More than 60 unique minute labels in an hour")
    for devices, ref in minutes:
        require(len(devices) == workers, "Device roster changed")
        if ref is not None:
            references.append(ref)
        simultaneous = ref is not None and all(value is not None for value in devices)
        if simultaneous:
            joint_refs.append(ref)
        for i, value in enumerate(devices):
            if value is None:
                continue
            own[i].append(value)
            if ref is not None:
                paired[i].append(value)
                paired_refs[i].append(ref)
            if simultaneous:
                joint[i].append(value)
    return dict(reference_minutes=len(references), reference=eligible_mean(references),
                device_minutes=list(map(len, own)), independent=list(map(eligible_mean, own)),
                paired_minutes=list(map(len, paired)), paired=list(map(eligible_mean, paired)),
                paired_references=list(map(eligible_mean, paired_refs)), joint_minutes=len(joint_refs),
                control=list(map(eligible_mean, joint)), control_reference=eligible_mean(joint_refs))


def senseur_minutes(raw_dir):
    """Read the verified six publisher CSV members and merge copies of the physical Antwerp reference."""
    origin = datetime(2020,5,4,tzinfo=timezone.utc)
    stop = datetime(2020,6,15,tzinfo=timezone.utc)
    by_device, canonical = [], {}
    source = MANIFEST["sources"]["senseurcity"]
    with ZipFile(raw_dir/source["archive"]) as archive:
        for spec in source["members"]:
            member=VerifiedZipMember(archive,spec)
            with io.TextIOWrapper(io.BufferedReader(member),encoding="utf-8-sig",newline="") as text:
                values,duplicates=senseur_member_records(text,spec["device"],origin,stop)
                member.verify()
            schema.merge_unique_reference_rows(canonical,values,duplicates,spec["device"])
            by_device.append({m:Fraction(r[1][0]) for m,r in values.items() if r[0]})
    refs = {m: Fraction(v["value"]) for m, v in canonical.items()}
    for t in range(1008):
        minutes = [([series.get(m) for series in by_device], refs.get(m)) for m in range(60*t, 60*(t+1))]
        yield (origin + timedelta(hours=t)).isoformat(), summarize_minutes(minutes, 6)


def cairsense_minutes(raw_dir):
    """Read the verified Denver workbook members and retain the union of unique minute labels."""
    source=MANIFEST["sources"]["cairsense"]
    sheets=[]
    with ZipFile(raw_dir/source["archive"]) as archive:
        shared,*worksheets=source["members"]
        strings=["".join(el.itertext()) for el in ET.fromstring(read_verified(archive,shared))]
        for spec in worksheets:
            rows=schema.read_xml_rows(read_verified(archive,spec),strings)
            decoded=schema.decode_epa_sheet(rows,spec["worksheet"])
            unique,_=schema.exclude_duplicate_labels(decoded)
            sheets.append({k:v for k,v in unique.items() if "2015-10-19"<=k<"2016-02-22"})
            del decoded,unique
    origin = datetime(2015, 10, 19)
    buckets = [[] for _ in range(3024)]
    for stamp in sorted(sheets[0].keys() | sheets[1].keys()):
        left, right = (sheet.get(stamp) for sheet in sheets)
        ref_a = None if left is None else schema.reference_number(left["SoC"])
        ref_b = None if right is None else schema.reference_number(right["SoC"])
        require(left is None or right is None or ref_a == ref_b, f"Conflicting SoC copies at {stamp}")
        devices = []
        for i, name in enumerate(schema.WORKERS):
            sheet = left if i < 3 else right
            devices.append(None if sheet is None else schema.reference_number(sheet[name]))
        t = (datetime.fromisoformat(stamp) - origin) // timedelta(hours=1)
        buckets[t].append((devices, ref_a if ref_a is not None else ref_b))
    for t, minutes in enumerate(buckets):
        yield (origin + timedelta(hours=t)).isoformat(), summarize_minutes(minutes, 6)


def prepare_site(site, raw_dir):
    """Write exact hour inputs; verify every development control count, report and reference."""
    _, warmup, planned, _, workers = SITES[site]
    if site == "epa_nc":
        publisher = prepare_epa(raw_dir)["publisher_hours.json"]
        verify_prepared_value("epa_nc/publisher_hours.json", publisher)
        hours = [(r["timestamp"], dict(publisher=r["reports"],
                  reference=r["reference_text"] if r["reference_available"]["main"] else None))
                 for r in publisher["rows"][672:]]
    else:
        name = "offline_hourly_inputs.json" if site == "senseurcity" else "hourly_inputs.json"
        rel = f"{site}/{name}"
        prepared=prepare_senseur(raw_dir) if site=="senseurcity" else prepare_cairsense(raw_dir)
        baseline=prepared[name]
        verify_prepared_value(rel,baseline)
        reasons={}
        if site=="senseurcity":
            baseline=baseline[672:]
            source=senseur_minutes(raw_dir)
        else:
            quality=prepared["hour_quality.json"]
            verify_prepared_value("cairsense/hour_quality.json",quality)
            reasons={r["timestamp"]:r for r in quality}
            source=cairsense_minutes(raw_dir)
        hours = []
        for (stamp, hour), old in zip(source, baseline, strict=True):
            require((stamp, hour["joint_minutes"], hour["control"], hour["control_reference"]) ==
                    (old["timestamp"], old["common_minutes"], old["raw_means"] or [None]*workers, old["reference"]),
                    f"Control differs from the frozen input at {site}/{stamp}")
            if reasons:
                diagnostic = reasons[stamp]
                counts = [int(diagnostic[f"{device}_reference_paired_minutes"]) for device in schema.WORKERS]
                require(hour["paired_minutes"] == counts and hour["reference_minutes"] == int(diagnostic["reference_valid_minutes"]),
                        f"CAIRSENSE minute overlap differs at {stamp}")
                hour["old_reason"] = diagnostic["reason"]
            hours.append((stamp, hour))
    require(len(hours) == planned + warmup, f"Incomplete schedule: {site}")
    with archive_text(DATA / f"{site}_hours.jsonl.gz") as stream:
        for t, (stamp, hour) in enumerate(hours):
            require(t == 0 or datetime.fromisoformat(stamp) - datetime.fromisoformat(hours[t-1][0]) == timedelta(hours=1),
                    f"Discontinuous calendar: {stamp}")
            stream.write(json.dumps(dict(evaluation_hour=t-warmup, timestamp=stamp, **hour), separators=(",", ":"))+"\n")
    expected=json.loads((HERE/"results/reproduction.json").read_bytes())["first_run_sha256"]
    name=f"data/{site}_hours.jsonl.gz"
    require(digest_file(HERE/name)==expected[name], f"Rebuilt hours differ from released inputs: {site}")
    print(f"{site}: {len(hours)} clock hours verified", flush=True)


def summarize_support():
    """Tabulate sensor counts, individual matching sensitivity and the fate of each old CAIRSENSE hour."""
    from statistics import fmean
    availability, sensor_errors, recovery = [], [], []
    for site, (_, warm, _, _, n) in SITES.items():
        rows = load_hours(site)[warm:]
        for panel in (["publisher"] if site == "epa_nc" else ["control", "independent", "paired"]):
            cells = [[0, 0] for _ in range(n+1)]
            for row in rows:
                count = sum(v is not None for v in row[panel])
                ref = row["control_reference" if panel == "control" else "reference"]
                cells[count][0] += 1
                cells[count][1] += int(ref is not None)
            for count, (total, scored) in enumerate(cells):
                availability.append(dict(site=site, panel=panel, qualified_devices=count, hours=total, valid_reference_hours=scored))
        if site == "epa_nc":
            continue
        for device in range(n):
            own, paired = {}, {}
            for row in rows:
                for key, ref, target in (("independent", row["reference"], own),
                                          ("paired", row["paired_references"][device], paired)):
                    value = row[key][device]
                    if value is not None and ref is not None:
                        target[row["evaluation_hour"]] = abs(float(Fraction(value)-Fraction(ref)))
            common = sorted(own.keys() & paired.keys())
            sensor_errors.append(dict(site=site, device_index=device, independent_report_hours=sum(r["independent"][device] is not None for r in rows),
                paired_report_hours=sum(r["paired"][device] is not None for r in rows), independent_scored=len(own), paired_scored=len(paired),
                common_hours=len(common), independent_own_mae=fmean(own.values()), paired_own_mae=fmean(paired.values()),
                independent_common_mae=fmean(own[t] for t in common), paired_common_mae=fmean(paired[t] for t in common),
                paired_minus_independent_common_mae=fmean(paired[t]-own[t] for t in common)))
        if site == "cairsense":
            for row in rows:
                offered = [encode(float(Fraction(v)), 100) for v in row["independent"] if v is not None]
                admitted = sum(0 <= v <= 10000 for v in offered)
                recovery.append(dict(timestamp=row["timestamp"], evaluation_hour=row["evaluation_hour"], old_reason=row["old_reason"],
                    paired_eligible=sum(v is not None for v in row["paired"]), independent_eligible=len(offered),
                    valid_reference=int(row["reference"] is not None), r5_rejected=len(offered)-admitted,
                    admitted=admitted, quorum2=int(admitted >= 2), quorum3=int(admitted >= 3)))
    write_rows(DATA / "availability.csv", availability)
    write_rows(DATA / "device_minute_sensitivity.csv", sensor_errors)
    write_rows(DATA / "cairsense_recovery.csv.gz", recovery)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site", choices=list(SITES))
    parser.add_argument("--raw-dir",type=Path,required=True,help="directory with the three public source archives/files")
    args = parser.parse_args()
    check_source_seal()
    for site_key in ([args.site] if args.site else list(SITES)):
        prepare_site(site_key,args.raw_dir)
    if not args.site:
        summarize_support()
