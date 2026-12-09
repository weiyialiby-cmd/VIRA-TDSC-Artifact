"""Check Table 7 and Fig. 5 from compact evidence, with optional read-only raw replay."""
import argparse
import hashlib
import itertools
from pathlib import Path
import re
import sys

from n100_evidence import (BASELINE, CORE, GIB, LIMITS, METHODS, ROOT, SCHEDULE, SUITE,
                           archived_table, check_design, check_lifecycle, cost_statistics,
                           read_json, read_measurement, require, sha256, table_row, verify_core)

sys.path.insert(0, str(CORE))
EVIDENCE = ROOT / "evidence"


def inventory(path, expected):
    """Load a bounded original inventory, rejecting ambiguous and nonrelative paths."""
    entries = {}
    for line in path.read_text(encoding="utf8").splitlines():
        digest, name = line.split("  ", 1)
        require(re.fullmatch(r"[0-9a-f]{64}", digest) and name not in entries
                and re.fullmatch(r"[\w.-]+(?:/[\w.-]+)?", name)
                and not {".", ".."} & set(name.split("/")), f"Bad inventory entry {name}")
        entries[name] = digest
    require(len(entries) == expected, f"Unexpected inventory size in {path.name}")
    return entries


def verify_prefixes(row, record, cost, hashes):
    """Recompute six online and traffic prefixes and the role digest from compact source fields."""
    require(all(record[key] == value for key, value in row.items()), "Trace identity or totals changed")
    times = [(ns - record["first_freeze_ns"]) / 1e9 for ns in record["state_update_ns"]]
    sent = record["round_send_bytes"]
    require(set(sent) == {"workers", "P", "A"} and all(len(group) == 6 and min(group) > 0
            for group in sent.values()), "Incomplete sender groups")
    sizes = list(itertools.accumulate(map(sum, zip(*sent.values()))))
    require(len(times) == len(sizes) == 6 and times == record["prefix_online_seconds"]
            and sizes == record["prefix_socket_send_bytes"] and record["shutdown_send_bytes"] == 17
            and sizes[-1] + 17 == row["local_framed_send_bytes"] and times[-1] == row["online_wall_seconds"],
            "Incorrect time or traffic prefixes")
    for t, item in enumerate(cost["rounds"]):
        elapsed = times[t] - (times[t - 1] if t else 0)
        require(0 < item["online_wall_seconds"] <= elapsed + 1e-8
                and (t or abs(item["online_wall_seconds"] - elapsed) < 1e-8), "Inconsistent round boundaries")
    names = ["P.json", "A.json"] + [f"worker_{i}.json" for i in range(100)]
    digest = hashlib.sha256("".join(f"{name} {hashes[name]}\n" for name in names).encode("ascii"))
    require(digest.hexdigest() == record["role_logs_digest"], "Role inventory digest mismatch")


def verify_series():
    """Check the six archived session records, two baselines and their published rounded values."""
    verify_core()
    data = read_json(EVIDENCE / "n100_costs.json")
    profile = data["profile"]
    traces = read_json(EVIDENCE / "round_prefixes.json")
    require(data["suite"] == traces["suite"] == profile["suite"] == SUITE
            and profile["resource_limits"] == LIMITS and profile["sample_period_ms"] == 250
            and profile["timeout_seconds"] == 900 and profile["verifier_threads"] == 4
            and profile["python"] == "3.12.14" and profile["cryptography"] == "50.0.2"
            and "26300" in profile["os"] and profile["r5_openssl"].startswith("OpenSSL 3.5.8 ")
            and sha256(BASELINE) == data["published_baseline_sha256"], "Runtime or input mismatch")
    hashes = inventory(EVIDENCE / "SHA256SUMS", 1298)
    require(sha256(EVIDENCE / "SUMMARY_N100.md") == hashes["SUMMARY_N100.md"], "Summary changed")
    rows = data["scale_sessions"]
    records = traces["scale_sessions"]
    for (label, method, rep), row, record in zip(SCHEDULE, rows, records, strict=True):
        folder = EVIDENCE / label
        local = inventory(folder / "SESSION_SHA256SUMS", 215)
        require(all(hashes[f"{label}/{name}"] == digest for name, digest in local.items()), label)
        for path in folder.iterdir():
            if path.name != "runner_profile.json":
                require(sha256(path) == hashes[f"{label}/{path.name}"], f"Metadata changed: {path.name}")
        design = read_json(folder / "design.json")
        check_design(design, method, rep)
        session = read_json(folder / "session.json")
        check_lifecycle(session, design)
        cost, validation, measured = [read_json(folder / name) for name in
            ("cost.json", "validation.json", "verified_metrics.json")]
        require(row == dict(measured, id=label, path=label) and row["n"] == 100
                and row["method"] == method and session["session"] == label
                and read_json(folder / "runner_profile.json") == profile, f"Identity mismatch: {label}")
        require(validation["passed"] and len(validation["checks"]) == row["independent_checks"] == 706
                and all(test["passed"] for test in validation["checks"]), f"Recorded check failed: {label}")
        require(all(cost[key] == row[key] for key in ("n", "method", "completed_rounds", "accepted",
                "audits", "full_session_seconds", "online_wall_seconds", "local_framed_send_bytes",
                "sampled_tree_peak_bytes")) and all(session[k] == row[k] for k in ("full_session_seconds",
                "sampled_tree_peak_bytes", "sampled_tree_private_peak_bytes"))
                and validation["local_framed_send_bytes"] == cost["local_framed_send_bytes"]
                and row["completed_rounds"] == len(cost["rounds"]) == 6
                and row["accepted"] == 600 and row["audits"] == 12
                and all(r["round"] == t and r["accepted"] == 100 and r["audits"] == 2 for t, r in enumerate(cost["rounds"]))
                and sum(r["platform_verify_wall_seconds"] for r in cost["rounds"]) == row["report_verification_seconds"],
                f"Cost or budget mismatch: {label}")
        verify_prefixes(row, record, cost, local)
    require(sum(r["memory_samples"] for r in records) == 2524
            and round(min(r["min_available_bytes"] for r in records) / GIB, 3) == 6.923,
            "Memory sample metadata mismatch")
    require(data["table"] == archived_table() + [table_row(rows, 100, method) for method in METHODS]
            and data["n100_statistics"] == {method: cost_statistics(rows, 100, method) for method in METHODS},
            "Aggregate mismatch")
    summary = (EVIDENCE / "SUMMARY_N100.md").read_text(encoding="utf8")
    for r in data["table"]:
        line = (f"| {r['n']} | {r['method'][2:]} | {r['total_s']:.3f} [{r['min_s']:.3f}, {r['max_s']:.3f}] "
                f"| {r['online_s']:.3f} | {r['avg_round_s']:.3f} | {r['admission_s']:.3f} | {r['sent_mib']:.3f} "
                f"| {r['working_mib']:.2f} | {r['private_mib']:.2f} |")
        require(line in summary, "Published summary rounding mismatch")
    print("Compact evidence passed: 6 sessions, 3,600 admissions, 72 audits, 4,236 recorded checks, 36 prefixes.")
    return hashes, traces


def verify_original(root, hashes, traces):
    """Read and hash a separately held original archive and recheck the full native role transcripts."""
    from extract_prefixes import extract_all
    from run_online_profile import select_suite
    select_suite()
    from verify_session import check_protected_session
    for name, checksum in hashes.items():
        path = root / name
        require(path.resolve().is_relative_to(root.resolve()) and sha256(path) == checksum, name)
    require(extract_all(root) == traces, "Trace extraction differs from the release")
    for label, _, _ in SCHEDULE:
        d = root / label
        design = read_json(d / "design.json")
        checks = check_protected_session(d, design)
        require(checks["checks"] == read_json(d / "validation.json")["checks"]
                and read_measurement(d, design, checks) == read_json(d / "verified_metrics.json"), label)
    print("Original files passed: all 1,298 digests, six independent replays and Fig. 5 trace extractions.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original-output", type=Path, help="separately held full original archive")
    args = parser.parse_args()
    original_hashes, archived_traces = verify_series()
    if args.original_output is not None:
        verify_original(args.original_output, original_hashes, archived_traces)
