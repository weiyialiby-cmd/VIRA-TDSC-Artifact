"""Run P-256/Fischlin on the original synthetic workloads.

Usage: python -B crypto/run_online_profile.py {micro,session,scale,scale6,scale30} NEW_OUTPUT
Scale measurement uses Windows resource counters; session is a functional Socket run.
"""
from pathlib import Path
import hashlib
import json
import os
import sys
import statistics
import time

SCRIPTS = Path(__file__).resolve().parent
FIXTURE = SCRIPTS / "fixtures" / "single_report.json"
SESSION_INPUT = SCRIPTS / "fixtures" / "protected_rounds.json"
SESSION_SCHEDULE = SCRIPTS / "fixtures" / "session_schedule.json"


def select_suite():
    """Select the measured P-256/Fischlin suite for both native admission lookups."""
    from carat.crypto import ciphertext_bound_range_proof as suite
    from carat.protocol import protected_reports as admission
    from r5_online import OnlineRangeProof
    # The archived single-message verifier constructs its own public-key-only provider.
    # Bind both constructor lookups to the same wire suite in this dedicated runner.
    suite.CiphertextBoundRangeProofPrototype=OnlineRangeProof
    admission.CiphertextBoundRangeProofPrototype=OnlineRangeProof

def write_once(path,data):
    """Exclusively write a complete JSON measurement; never replace a previous series."""
    with path.open("x",encoding="utf8") as stream:
        json.dump(data,stream,allow_nan=False,indent=2)

def provenance():
    """Identify actual suite sources, clock, crypto backend and interpreter for comparisons."""
    import ssl
    import benchmark_single_report as benchmark
    from r5_online import SUITE
    return dict(suite=SUITE,machine=benchmark.machine_description(),openssl=ssl.OPENSSL_VERSION,
                sources={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in
                         (Path(__file__),SCRIPTS/"benchmark_single_report.py",SCRIPTS/"r5_p256.py",SCRIPTS/"r5_online.py",FIXTURE)})

def micro(output):
    """Use the original 36 signed report slots and complete platform handler, excluding three warm-ups."""
    import benchmark_single_report as benchmark
    import single_report_handler as handler
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    api=handler.crypto_dependencies()
    record=provenance()
    record["reports"]=benchmark.measure_reports(fixture,api,handler)
    measured=[r for r in record["reports"] if not r["warmup"]]
    summary={}
    for k in ("worker_ns","platform_ns","r5_inside_platform_ns"):
        q1,median,q3=statistics.quantiles([r[k]*1e-9 for r in measured],method="inclusive")
        summary[k]=dict(q1_seconds=q1,median_seconds=median,q3_seconds=q3)
    summary["r5_share_of_platform"]=sum(r["r5_inside_platform_ns"] for r in measured)/sum(r["platform_ns"] for r in measured)
    for k in ("proof_bytes","submission_frame_bytes"):
        summary[k]=statistics.median(r[k] for r in measured)
    record["summary"]=summary
    write_once(output,record)
    print(json.dumps(summary),flush=True)

def session_design(population, method, replicate):
    """Use the fixed six-round synthetic input, tiling readings only for the scale comparison."""
    if population not in (6, 30) or method not in ("A-History", "A-Equal") or replicate not in range(3):
        raise ValueError("Unrecognized published session configuration")
    design = json.loads(SESSION_INPUT.read_text(encoding="utf-8"))
    design.pop("weights")
    design.update(workers=population, n_cap=population, method=method,
                  session_timeout_seconds=900, name=f"VIRA-scale-{population}-{method}-{replicate}")
    design["reports_integer"] = [
        [row[worker % len(row)] for worker in range(population)]
        for row in design["reports_integer"]
    ]
    return design


def functional_session(output):
    """Run and validate one six-worker protected session without Windows resource instrumentation."""
    from protected_workload import execute_session
    from socket_frames import preflight_loopback
    from verify_session import check_protected_session
    preflight_loopback()
    design = session_design(6, "A-History", 0)
    execute_session(design, output, "functional")
    result = check_protected_session(output, design)
    write_once(output / "validation.json", result)
    if not result["passed"]:
        raise RuntimeError("Independent protected-session checks failed")
    print(json.dumps({k:v for k,v in result.items() if k != "checks"}), flush=True)


def scale_sessions(output, population=None):
    """Re-run the original guarded 6/30-worker schedule with independent verification."""
    if sys.platform != "win32":
        raise SystemExit("The archived scale timing and memory scope requires Windows. Use session for a portable functional run.")
    import measure_protected_scale as driver
    from socket_frames import preflight_loopback
    preflight_loopback()
    schedule = json.loads(SESSION_SCHEDULE.read_text(encoding="utf-8"))
    if population is not None:
        schedule = [entry for entry in schedule if entry["n"] == population]
    output.mkdir(exist_ok=False)
    write_once(output / "profile.json", provenance())
    rows = []
    for entry in schedule:
        design = session_design(entry["n"], entry["method"], entry["replicate"])
        dest = output / entry["id"]
        session = driver.execute_measured(design, dest)
        if session["remaining_role_pids"] or session["terminated"] or any(session["exit_codes"]):
            raise RuntimeError("Role lifecycle check failed")
        cost = driver.verify_and_summarize(dest, design)
        rows.append(dict(id=entry["id"], private_peak_bytes=session["sampled_tree_private_peak_bytes"], **cost))
        print(entry["id"], cost["full_session_seconds"], flush=True)
    write_once(output / "summary.json", rows)


# Spawn imports this same entry before unpickling a role.
if __name__ in ("__main__", "__mp_main__"):
    if len(sys.argv) != 3 or sys.argv[1] not in ("micro", "session", "scale", "scale6", "scale30"):
        raise SystemExit(__doc__)
    select_suite()
    if __name__ == "__main__":
        mode = sys.argv[1]
        target = Path(sys.argv[2]).resolve()
        if target.exists():
            raise FileExistsError(target)
        if mode == "micro":
            micro(target)
        elif mode == "session":
            functional_session(target)
        else:
            scale_sessions(target, {"scale":None, "scale6":6, "scale30":30}[mode])
