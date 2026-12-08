"""Compare one and four Fischlin verification threads on identical signed reports.
Run from the manuscript with python scripts/benchmark_verifier_threads.py NEW.json.
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import statistics
import sys
from time import perf_counter_ns
from unittest.mock import patch

import run_online_profile as profile


def time_admission(threads, handler, admission, message, credential, keys, registry, t, worker):
    """Time one complete native admission, changing only the real equation pool size."""
    import r5_online
    pools = []

    def equation_pool(*, max_workers):
        """Substitute the assigned thread count at the suite's one four-thread call site."""
        if max_workers != 4:
            raise ValueError("Unexpected suite default")
        pools.append(threads)
        return ThreadPoolExecutor(max_workers=threads)

    with patch.object(r5_online, "ThreadPoolExecutor", equation_pool):
        begin = perf_counter_ns()
        accepted, decisions, events = handler.verify_one_message(
            message, credential, keys, registry, t, worker, admission)
        elapsed = perf_counter_ns() - begin
    if (pools != [threads] or list(accepted) != [credential.pid] or len(decisions) != 1
            or not decisions[0]["accepted"] or len(events) != 1
            or events[0]["event"] != "REPORT_VERIFIED" or not 0 < events[0]["elapsed_ns"] <= elapsed):
        raise RuntimeError(f"Invalid admission at round {t}, worker {worker} using {threads} threads")
    return elapsed


def measure_thread_counts(output):
    """Generate each fixture report once and measure both thread counts in alternating order."""
    if output.exists():
        raise FileExistsError(output)
    profile.select_suite()
    from carat.protocol.pseudonym import PseudonymManager
    import single_report_handler as handler
    api = handler.crypto_dependencies()
    fixture = json.loads(profile.FIXTURE.read_text(encoding="utf-8"))
    interval = tuple(fixture["interval"])
    readings = fixture["reports_integer"]
    if ((fixture["paillier_bits"], fixture["q_y"], interval) != (2048, 100, (0, 10000))
            or len(readings) != 6 or any(len(row) != 6 for row in readings)):
        raise ValueError("Unexpected protected scale inputs")
    evidence = profile.provenance()
    evidence.update(driver_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                    started_utc=datetime.now(timezone.utc).isoformat(),
                    boundary="Parsed signed message through complete native admission, including equation pool creation and shutdown; fresh replay state per verification.",
                    design="Three paired warm-ups, then 36 fresh signed fixture reports, 18 measured first at each thread count. Sequential admissions. Identical signed bytes and public inputs within each pair.",
                    clock="time.perf_counter_ns")
    public = api.PaillierBackend.generate_keypair(bits=2048).public_key
    provider = api.CiphertextBoundRangeProofPrototype(api.PaillierBackend(public))
    verifiers = {n: api.CiphertextBoundRangeProofPrototype(api.PaillierBackend(public)) for n in (1, 4)}
    keys = api.generate_keypair()
    worker_keys = [api.generate_keypair() for _ in range(6)]
    task = "VIRA-single-report-benchmark"
    registry = PseudonymManager(task, keys, run_id=task, data_root="a-effect-fixed-input")
    slots = [(True, 0, w, readings[0][w]) for w in range(3)]
    slots.extend((False, t, w, value) for t, row in enumerate(readings, 1) for w, value in enumerate(row))
    records = []
    for index, (warmup, t, worker, value) in enumerate(slots):
        context = dict(run_id=task, task_id=task, round_id=t, q_y=fixture["q_y"],
                       interval_version="fixed-development-0-100")
        pid = registry.generate_pid(worker, t)
        credential = registry.create_credential(worker, t, pid)
        signed = api.create_signed_encrypted_report(provider, worker_keys[worker].private_key,
                                                     value, interval, pid=pid, **context)
        message = {"credential": {"canonical_hex": credential.canonical_bytes().hex(),
                                  "signature": credential.signature.hex()}, "reports": [handler.report_wire(signed)]}
        order = [1, 4] if index % 2 else [4, 1]
        elapsed = {}
        for threads in order:
            admission = api.ProtectedReportAdmission(verifiers[threads], interval, context,
                                                     {pid: worker_keys[worker].public_key})
            elapsed[threads] = time_admission(threads, handler, admission, message, credential,
                                              keys, registry, t, worker)
        records.append(dict(warmup=warmup, context_round=t, worker=worker, encoded_reading=value,
                            report_digest=signed.report_digest, order=order, accepted_both=True, platform_ns=elapsed))
    if len({r["report_digest"] for r in records}) != 39:
        raise ValueError("Repeated signed report digest")
    measured = [r for r in records if not r["warmup"]]
    evidence["reports"] = records
    evidence["summary_seconds"] = {
        n: dict(zip(("q1", "median", "q3"), statistics.quantiles(
            [r["platform_ns"][n] / 1e9 for r in measured], method="inclusive"))) for n in (1, 4)}
    evidence["finished_utc"] = datetime.now(timezone.utc).isoformat()
    profile.write_once(output, evidence)
    print(json.dumps(evidence["summary_seconds"]), flush=True)


if __name__ == "__main__":
    measure_thread_counts(Path(sys.argv[1]))
