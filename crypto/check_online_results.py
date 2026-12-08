"""Recompute the reported serial measurements and the conditional joint-view bounds."""
from decimal import Decimal, localcontext
from pathlib import Path
import json
import statistics

HERE=Path(__file__).resolve().parent / "measurements"

def check_serial_reports():
    """Check the common input slots and report group medians in seconds and bytes."""
    groups=[]
    for file in ("legacy_report_comparison.json","online_report_timings.json"):
        trial=json.loads((HERE/file).read_text(encoding="utf8"))
        reports=trial["reports"]
        measured=[r for r in reports if not r["warmup"]]
        assert len(reports)==39 and len(measured)==36 and all(r["accepted"] for r in reports)
        assert len({r["ciphertext_sha256"] for r in reports})==39
        assert all(0<r["r5_inside_platform_ns"]<=r["platform_ns"] and
                   0<r["proof_bytes"]<r["submission_frame_bytes"] for r in measured)
        groups.append(measured)
    coords=("worker","input_row","context_round","encoded_reading")
    assert [[r[k] for k in coords] for r in groups[0]]==[[r[k] for k in coords] for r in groups[1]]
    for rows in groups:
        print({k:statistics.median(r[k] for r in rows)/(1e9 if k.endswith("_ns") else 1)
              for k in ("worker_ns","platform_ns","r5_inside_platform_ns","proof_bytes","submission_frame_bytes")})

def check_thread_pairs():
    """Recompute admission quartiles from paired reports and verify slots, ordering and provenance."""
    paired = json.loads((HERE / "online_verifier_thread_timings.json").read_text(encoding="utf8"))
    prior = json.loads((HERE / "online_report_timings.json").read_text(encoding="utf8"))
    assert paired["suite"] == prior["suite"] and paired["sources"] == prior["sources"]
    # The archived digest describes the original driver before artifact packaging.
    assert len(bytes.fromhex(paired["driver_sha256"])) == 32
    reports = paired["reports"]
    assert len(reports) == 39 and len({r["report_digest"] for r in reports}) == 39
    coords = ("warmup", "context_round", "worker", "encoded_reading")
    assert [[r[k] for k in coords] for r in reports] == [[r[k] for k in coords] for r in prior["reports"]]
    assert all(r["accepted_both"] and sorted(r["order"]) == [1, 4] for r in reports)
    measured = [r for r in reports if not r["warmup"]]
    assert len(measured) == 36 and sum(r["order"][0] == 1 for r in measured) == 18
    for threads in ("1", "4"):
        times = [r["platform_ns"][threads] / 1e9 for r in measured]
        assert min(times) > 0
        quartiles = dict(zip(("q1", "median", "q3"), statistics.quantiles(times, method="inclusive")))
        assert paired["summary_seconds"][threads] == quartiles
        print(f"Platform admission, {threads} verifier thread(s): {quartiles}")


def check_scale_sessions():
    """Recompute the published six-round cost aggregates from twelve archived sessions."""
    evidence = json.loads((HERE / "online_scale_costs.json").read_text(encoding="utf-8"))
    sessions = evidence["scale_sessions"]
    assert len(sessions) == 12 and len(evidence["table"]) == 4
    grouped = {(item["n"], item["method"]) for item in evidence["table"]}
    assert grouped == {(n, method) for n in (6, 30) for method in ("A-History", "A-Equal")}
    mib = 2**20
    for item in evidence["table"]:
        n, method = item["n"], item["method"]
        rows = [row for row in sessions if row["n"] == n and row["method"] == method]
        assert len(rows) == 3 and all(
            row["accepted"] == 6 * n and row["audits"] == 12 for row in rows)
        costs = [row["full_session_seconds"] for row in rows]
        expected = {
            "total_s": statistics.median(costs), "min_s": min(costs), "max_s": max(costs),
            "online_s": statistics.median(row["online_wall_seconds"] for row in rows),
            "sent_mib": statistics.median(row["local_framed_send_bytes"] for row in rows)/mib,
            "working_mib": statistics.median(row["sampled_tree_peak_bytes"] for row in rows)/mib,
            "private_mib": statistics.median(row["sampled_tree_private_peak_bytes"] for row in rows)/mib,
            "admission_s": statistics.median(row["report_verification_seconds"] for row in rows),
        }
        for field, value in expected.items():
            assert abs(float(item[field])-value) <= 1e-8, (n, method, field)
        print(f"Scale {n}/{method}: {len(rows)} archived sessions verified")


def print_privacy_budget():
    """Report analytic error and conditional total for the stated example, without estimating CPA hardness."""
    with localcontext() as ctx:
        ctx.prec=80
        two=Decimal(2)
        q=int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",16)
        r,b,t,s=16,8,16,64
        M=10000
        B=two**(M.bit_length()+t+s)
        assert 2*(B+M*(2**t-1))+M*(2**t-1)<q
        Q=J=two**40
        for T in (6,512):
            H=100*T
            simulation=H*(29*Q/q+r*(two**b-1)*M/(2*B+1)+r*(1-two**(-b))**(2**t))
            extraction=2*Q*two**(-b*r)
            digest=4*J**2*two**(-256)
            explicit=simulation+extraction+digest
            total=explicit+two**(-60)
            assert total < two**(-40)
            print(f"T={T} explicit={explicit:.10E} total_if_summed_CPA_le_2^-60={total:.10E}")

if __name__=="__main__":
    check_serial_reports()
    check_thread_pairs()
    check_scale_sessions()
    print_privacy_budget()
