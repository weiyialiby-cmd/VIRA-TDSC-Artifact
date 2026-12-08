"""Verify paired online P--A measurements and regenerate their CSV, JSON and LaTeX tables."""
import argparse
import csv
import json
import math
import statistics
from pathlib import Path
from tempfile import TemporaryDirectory


METHODS = ("vira", "two_share")
CONFIGURATIONS = tuple((n, k) for n in (6, 30, 100) for k in (1, 2))
RAW_NAME = "pa_twoshare_raw.json"
CSV_NAME = "pa_twoshare_rounds.csv"
SUMMARY_NAME = "pa_twoshare_summary.json"
TEX_NAME = "pa_twoshare_table_rows.tex"
CHECK_RAW = "pa_twoshare_check_raw.json"
CHECK_CSV = "pa_twoshare_check_rounds.csv"
CHECK_SUMMARY = "pa_twoshare_check_summary.json"
CHECK_TEX = "pa_twoshare_check_table_rows.tex"
SHARED_FIELDS = ("fixture_id", "readings", "weights", "selected_indices", "reference", "tolerance", "scale")


def require(condition, message):
    """Reject an invalid measurement even when Python assertions are disabled."""
    if not condition:
        raise ValueError(message)


def framed_totals(row):
    """Count the full socket frame once in the sending direction and count request/reply flights."""
    events = row["frame_events"]
    require(bool(events), "Missing frame events")
    totals = {"P>A": 0, "A>P": 0}
    directions = []
    for event in events:
        direction, size = event["direction"], event["bytes"]
        require(direction in totals and type(size) is int and size > 4, "Invalid framed byte count")
        require(isinstance(event["label"], str) and event["label"], "Missing protocol message label")
        if "payload_bytes" in event:
            require(size == event["payload_bytes"] + 4, "Frame size omits or duplicates its length prefix")
        totals[direction] += size
        if not directions or directions[-1] != direction:
            directions.append(direction)
    require(directions[0] == "P>A" and directions[-1] == "A>P", "Incomplete P--A request/reply flights")
    flights = len(directions) // 2
    require(row["round_trips"] == flights, "Round trips do not agree with the recorded message flights")
    # The two-share arm batches P's weight shares with its masked differences
    # and batches A's differences with its numerator share in the return flight.
    expected = [("aggregate_request", "P>A"), ("aggregate_receipt", "A>P")]
    if row["k"]:
        expected += [("audit_request", "P>A"), ("audit_receipt", "A>P")]
    require([(e["label"], e["direction"]) for e in events] == expected,
            "Unexpected labelled P--A phase sequence")
    return {"p_to_a_bytes": totals["P>A"], "a_to_p_bytes": totals["A>P"],
            "frame_bytes": sum(totals.values()), "frame_count": len(events), "round_trips": flights}


def check_plaintext_result(row):
    """Recompute the integer numerator and reference verdicts in selected-worker order."""
    n, k = row["n"], row["k"]
    y, weights, selected = row["readings"], row["weights"], row["selected_indices"]
    require(len(y) == len(weights) == n, "Fixture length disagrees with admitted report count")
    require(all(type(x) is int for x in y + weights), "Expected encoded integer reports and weights")
    require(all(0 <= v <= 10000 for v in y) and all(1 <= w <= 1000 for w in weights),
            "Fixture outside the Table 6 numerical profile")
    require(len(selected) == len(set(selected)) == k and
            all(type(i) is int and 0 <= i < n for i in selected), "Invalid selected worker indices")
    scale, reference, tolerance = row["scale"], row["reference"], row["tolerance"]
    require(scale == 100 and math.isfinite(reference) and math.isfinite(tolerance) and tolerance >= 0,
            "Invalid reference comparison")
    require(type(row["numerator"]) is int and row["numerator"] == sum(w*v for w,v in zip(weights,y)),
            "Returned numerator disagrees with the independent plaintext calculation")
    bits = row["audit_bits"]
    require(all(type(b) in (bool,int) and b in (0,1) for b in bits), "Expected binary audit results")
    require(list(bits) == [int(abs(y[i] / scale - reference) <= tolerance) for i in selected],
            "Returned audit bits disagree with the selected reference comparisons")


def verify_repetitions(rows, configurations, warmups, measurements):
    """Check every method and pairing, including exact inputs, results and wire counts in warm-ups."""
    require(type(warmups) is int and warmups >= 0 and type(measurements) is int and measurements >= 1,
            "Invalid warm-up or measured repetition count")
    cases = [tuple(pair) for pair in configurations]
    require(bool(cases) and len(cases) == len(set(cases)), "Missing or duplicated configuration")
    require(all(type(n) is int and type(k) is int and n >= 2 and 0 <= k <= n for n,k in cases),
            "Invalid worker or audit count")
    keys = {}
    metrics = {}
    for row in rows:
        key = (row["n"], row["k"], row["round_index"], row["method"])
        require(key not in keys and row["method"] in METHODS, f"Unknown or duplicate method record {key}")
        require(type(row["elapsed_ns"]) is int and row["elapsed_ns"] > 0, f"Empty timing at {key}")
        require(row["order"] in (1,2), f"Invalid execution order at {key}")
        require(isinstance(row["fixture_id"], str) and len(bytes.fromhex(row["fixture_id"])) == 32,
                f"Invalid fixture identifier at {key}")
        check_plaintext_result(row)
        metrics[key] = framed_totals(row)
        keys[key] = row
    expected = {(n,k,i,method) for n,k in cases for i in range(warmups + measurements) for method in METHODS}
    require(set(keys) == expected, "Missing, extra or misnumbered repetition records")
    for n,k in cases:
        for i in range(warmups + measurements):
            first, second = [keys[n,k,i,m] for m in METHODS]
            require(all(first[field] == second[field] for field in SHARED_FIELDS), f"Unmatched inputs at {n,k,i}")
            require({first["order"],second["order"]} == {1,2}, f"Duplicate execution order at {n,k,i}")
            require(first["numerator"] == second["numerator"] and first["audit_bits"] == second["audit_bits"],
                    f"Paired outputs differ at {n,k,i}")
    return keys, metrics


def distribution(values):
    """Compute the median and the linearly interpolated inclusive quartiles used in Table 6."""
    if len(values) == 1:
        return dict(q1=values[0], median=values[0], q3=values[0])
    q1, median, q3 = statistics.quantiles(values, n=4, method="inclusive")
    return dict(q1=q1, median=median, q3=q3)


def summarize(keys, metrics, configurations, warmups, measurements):
    """Describe the timed rounds only; retain exact frame byte units alongside wall-clock milliseconds."""
    cases = []
    for n,k in configurations:
        methods = {}
        for method in METHODS:
            timed = [(n,k,i,method) for i in range(warmups, warmups + measurements)]
            methods[method] = {"elapsed_ms": distribution([keys[x]["elapsed_ns"] / 1_000_000 for x in timed])}
            for field in ("frame_bytes", "p_to_a_bytes", "a_to_p_bytes", "frame_count", "round_trips"):
                methods[method][field] = distribution([metrics[x][field] for x in timed])
        cases.append({"n":n, "k":k, "methods":methods})
    return {"quantiles":"inclusive linear interpolation at positions (N-1)*p; median [Q1, Q3]",
            "byte_scope":"Sum of actual P-to-A and A-to-P application frames, each counted once; includes signatures and four-byte length prefixes.",
            "round_trip_scope":"Count from consecutive message directions, with one completed request/receipt flight per active phase.",
            "two_share_scope":"Online lower-bound implementation with shares already admitted, fresh multiplication triples available, and no client joint-proof or offline preprocessing cost.",
            "warmups_per_configuration":warmups, "measured_pairs_per_configuration":measurements,
            "verified_pairs_including_warmups":sum(1 for key in keys if key[-1] == "vira"),
            "verified_measured_pairs":len(cases)*measurements, "configurations":cases}


def render_rows(summary):
    """Render six data columns, each grouped by method; table headers belong to the caller."""
    lines = ["% n, k, milliseconds (VIRA, Two-share), KiB (VIRA, Two-share), RTT (VIRA, Two-share).",
             "% Cells report median [Q1, Q3] across measured rounds. KiB = 1024 framed bytes.",
             "% Two-share is the online-only cost with pre-generated triples and pre-admitted shares."]
    for case in summary["configurations"]:
        cells = [str(case["n"]), str(case["k"])]
        for field, unit in (("elapsed_ms",1), ("frame_bytes",1024), ("round_trips",1)):
            for method in METHODS:
                d = case["methods"][method][field]
                values = [d[q] / unit for q in ("median", "q1", "q3")]
                median, low, high = ([f"{v:.3f}" for v in values] if field != "round_trips"
                                     else [f"{v:g}" for v in values])
                cells.append(f"${median}\\,[{low},{high}]$")
        lines.append(" & ".join(cells) + r"\\")
    return "\n".join(lines) + "\n"


def write_results(output_dir, rows, metadata, warmups=3, measurements=30, configurations=CONFIGURATIONS,
                  *, save_raw=True):
    """Validate first, then publish the raw JSON and its per-method CSV, summary JSON and table rows."""
    output = Path(output_dir)
    cases = list(configurations)
    keys, metrics = verify_repetitions(rows, cases, warmups, measurements)
    summary = summarize(keys, metrics, cases, warmups, measurements)
    output.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output) as td:
        staging = Path(td)
        if save_raw:
            raw = {"schema":1, "metadata":metadata, "configurations":cases, "warmups":warmups,
                   "measurements":measurements, "rows":rows}
            (staging/RAW_NAME).write_text(json.dumps(raw, ensure_ascii=False, allow_nan=False,
                separators=(",",":"))+"\n", encoding="utf8")
        with (staging/CSV_NAME).open("w", encoding="utf8", newline="") as out:
            fields = ("n","k","round_index","warmup","method","order","fixture_id","elapsed_ns",
                      "frame_bytes","p_to_a_bytes","a_to_p_bytes","frame_count","round_trips",
                      "numerator","audit_bits","selected_indices","readings","weights",
                      "scale","reference","tolerance","frame_events")
            writer = csv.DictWriter(out, fields, lineterminator="\n")
            writer.writeheader()
            for row in rows:
                key = (row["n"],row["k"],row["round_index"],row["method"])
                line = {**row, **metrics[key], "warmup":int(row["round_index"] < warmups)}
                for field in ("audit_bits","selected_indices","readings","weights","frame_events"):
                    line[field] = json.dumps(row[field], separators=(",",":"))
                writer.writerow({field:line[field] for field in fields})
        (staging/SUMMARY_NAME).write_text(json.dumps(summary, indent=2, allow_nan=False)+"\n", encoding="utf8")
        (staging/TEX_NAME).write_text(render_rows(summary), encoding="utf8")
        for file in staging.iterdir():
            file.replace(output/file.name)
    return summary


def check_encoded_pair(pair):
    """Verify both reconstructed results, the oracle and frame counts from an untimed byte-queue run."""
    require(set(pair["methods"]) == set(METHODS), "Check must include both methods")
    require(type(pair["warmup"]) is bool, "Expected an explicit warm-up flag")
    selected = pair["selected_indices"]
    records = []
    for method in METHODS:
        report = pair["methods"][method]
        require(report["selected_indices"] == selected, "Selected indices differ across methods")
        check_plaintext_result({**pair, **report})
        require(report["numerator"] == pair["expected_numerator"] and
                report["audit_bits"] == pair["expected_audit_bits"], "Saved oracle output disagrees")
        events = report["frames"]
        require(all(f["prefix_bytes"] == 4 and f["signature_bytes"] == 64 for f in events),
                "Expected four-byte prefix and a signed Ed25519 frame")
        counted = framed_totals({"frame_events":[{**e, "bytes":e["encoded_bytes"]} for e in events],
                                 "method":method, "k":pair["k"], "round_trips":report["request_receipt_pairs"]})
        require(counted["frame_bytes"] == report["encoded_frame_bytes"], "Encoded-byte total disagrees")
        records.append({"n":pair["n"], "k":pair["k"], "round_index":pair["round_index"],
                        "warmup":pair["warmup"], "method":method, "numerator":report["numerator"],
                        "selected_indices":selected, "audit_bits":report["audit_bits"],
                        "encoded_p_to_a_bytes":counted["p_to_a_bytes"], "encoded_a_to_p_bytes":counted["a_to_p_bytes"],
                        "encoded_frame_bytes":counted["frame_bytes"], "encoded_frame_count":counted["frame_count"],
                        "request_receipt_pairs":counted["round_trips"], "frames":events})
    return records


def write_check_results(output_dir, pairs, metadata, warmups=3, measurements=30,
                        configurations=CONFIGURATIONS, *, save_raw=True):
    """Publish explicitly untimed encoding-check files; no field represents socket wall time or network bytes."""
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    configs = [tuple(c) for c in configurations]
    require(len(configs) == len(set(configs)) and warmups >= 0 and measurements > 0,
            "Invalid encoding-check plan")
    expected = {(n,k,i) for n,k in configs for i in range(warmups+measurements)}
    seen = set()
    records = []
    for pair in pairs:
        key = pair["n"], pair["k"], pair["round_index"]
        require(key in expected and key not in seen and pair["warmup"] == (key[2] < warmups),
                f"Unexpected or duplicated encoding-check case {key}")
        records.extend(check_encoded_pair(pair))
        seen.add(key)
    require(seen == expected, "Incomplete encoding-check matrix")
    stats = {"mode":"signed_frame_encoding_and_correctness_check_only",
             "transport":"In-process byte queues exercise the native length-prefixed frame encoder/decoder. No P--A socket wall time, socket send total or measured network RTT is available.",
             "byte_scope":"Full serialized signed application frames, each counted once, including each four-byte length prefix. KiB = 1024 bytes.",
             "interaction_scope":"Logical request/receipt pairs observed in the decoded transcript.",
             "two_share_scope":"Pre-generated independent triples and pre-admitted report shares; excludes offline preprocessing and client share proofs.",
             "warmups_per_configuration":warmups, "post_warmup_pairs_per_configuration":measurements,
             "verified_pairs_including_warmups":len(pairs), "verified_post_warmup_pairs":len(configs)*measurements,
             "quantiles":"inclusive linear interpolation, median [Q1, Q3], post-warmup pairs only", "configurations":[]}
    tex = ["% ENCODING CHECK ONLY: n, k, encoded KiB (VIRA, Two-share), logical request/receipt pairs (VIRA, Two-share).",
           "% Values are median [Q1, Q3] excluding warm-ups. No socket timings or network traffic measurements."]
    for n,k in configs:
        methods = {}
        for method in METHODS:
            selected = [r for r in records if (r["n"],r["k"],r["method"],r["warmup"]) == (n,k,method,False)]
            methods[method] = {field:distribution([r[field] for r in selected]) for field in
                               ("encoded_frame_bytes","encoded_p_to_a_bytes","encoded_a_to_p_bytes",
                                "encoded_frame_count","request_receipt_pairs")}
        stats["configurations"].append({"n":n,"k":k,"methods":methods})
        cells = [str(n),str(k)]
        for field in ("encoded_frame_bytes", "request_receipt_pairs"):
            for method in METHODS:
                dist = methods[method][field]
                values = [dist[q] for q in ("median","q1","q3")]
                median, q1, q3 = ([f"{v/1024:.3f}" for v in values] if field == "encoded_frame_bytes"
                                  else [f"{v:g}" for v in values])
                cells.append(f"${median}\\,[{q1},{q3}]$")
        tex.append(" & ".join(cells) + r"\\")
    with TemporaryDirectory(dir=output) as td:
        stage = Path(td)
        if save_raw:
            raw = {"schema":1, "mode":stats["mode"], "metadata":metadata, "configurations":configs,
                   "warmups":warmups, "measurements":measurements, "pairs":pairs}
            (stage/CHECK_RAW).write_text(json.dumps(raw,ensure_ascii=False,allow_nan=False,
                                                    separators=(",",":"))+"\n", encoding="utf8")
        with (stage/CHECK_CSV).open("w", encoding="utf8", newline="") as stream:
            writer = csv.DictWriter(stream, tuple(records[0]), lineterminator="\n")
            writer.writeheader()
            for row in records:
                line = dict(row)
                for key in ("frames","audit_bits","selected_indices"):
                    line[key] = json.dumps(row[key], separators=(",",":"))
                writer.writerow(line)
        (stage/CHECK_SUMMARY).write_text(json.dumps(stats,indent=2,allow_nan=False)+"\n", encoding="utf8")
        (stage/CHECK_TEX).write_text("\n".join(tex)+"\n", encoding="utf8")
        for file in stage.iterdir():
            file.replace(output/file.name)
    return stats


def main():
    """Recalculate the three derived files from saved measurements without starting either server."""
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--raw", type=Path, help="timed socket measurements")
    source.add_argument("--check-raw", type=Path, help="untimed signed-frame encoding checks")
    parser.add_argument("--output-dir", type=Path, help="default is the directory containing the raw JSON")
    args = parser.parse_args()
    path = args.raw or args.check_raw or Path(__file__).with_name(RAW_NAME)
    raw = json.loads(path.read_text(encoding="utf8"))
    require(raw["schema"] == 1, "Unsupported raw-measurement schema")
    if args.check_raw:
        require(raw["mode"] == "signed_frame_encoding_and_correctness_check_only", "Expected untimed raw checks")
        result = write_check_results(args.output_dir or path.parent,raw["pairs"],raw["metadata"],
                                     raw["warmups"],raw["measurements"],raw["configurations"],save_raw=False)
    else:
        result = write_results(args.output_dir or path.parent, raw["rows"], raw["metadata"],
                               raw["warmups"], raw["measurements"], raw["configurations"], save_raw=False)
    print(f"Verified {result['verified_pairs_including_warmups']} paired repetitions including warm-ups.")


if __name__ == "__main__":
    main()
