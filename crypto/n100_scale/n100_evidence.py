"""Read native logs, cross-check cryptographic evidence and reproduce Table 7 outside timing."""

import hashlib
import json
import math
import os
from datetime import datetime
from pathlib import Path
from statistics import median
from uuid import uuid4

ROOT = Path(__file__).resolve().parent
CORE = ROOT.parent
MIB = 1024**2
GIB = 1024**3
SUITE = "VIRA-R5-P256-FISCHLIN-S0-r16-b8-t16-s64-v1"
BASELINE = CORE / "measurements" / "online_scale_costs.json"
METHODS = ("A-History", "A-Equal")
SCHEDULE = [(f"n100_{label}_r{rep}", method, rep)
            for label, method in zip(("A-History", "B-Equal"), METHODS) for rep in range(3)]
LIMITS = dict(minimum_available_physical_bytes=GIB, minimum_commit_headroom_bytes=3 * GIB,
              next_role_reservation_bytes=64 * MIB, maximum_tree_private_bytes=5 * GIB,
              maximum_tree_working_set_bytes=6 * GIB)
CORE_MANIFEST = "a511c534df43c51d2179b746157227e81addc71c26119c3f39436f06650ba0e1"


def require(condition, message):
    """Fail closed on inconsistent inputs or evidence, even under Python optimization."""
    if not condition:
        raise ValueError(message)


def read_json(path):
    """Read one UTF-8 evidence file, propagating missing or truncated records."""
    return json.loads(path.read_text(encoding="utf-8"))


def atomic_text(path, text):
    """Publish a complete UTF-8 sidecar by replacing it within its own directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name("." + path.name + "." + uuid4().hex + ".tmp")
    with temp.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(text)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temp, path)


def save_json(path, record):
    """Write deterministic, finite JSON for human inspection and SHA-256 verification."""
    atomic_text(path, json.dumps(record, ensure_ascii=False, indent=2, allow_nan=False) + "\n")


def sha256(path):
    """Hash a file incrementally so large protocol logs do not inflate memory usage."""
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def manifest(base, files):
    """Return conventional relative SHA-256 lines for a fixed selection of regular files."""
    return "".join(f"{sha256(f)}  {f.relative_to(base).as_posix()}\n" for f in sorted(files))


def verify_core():
    """Check the unchanged published crypto modules and fixtures used by the measured series."""
    index = ROOT / "core_files.sha256"
    require(sha256(index) == CORE_MANIFEST, "Unexpected core manifest")
    lines = index.read_text(encoding="ascii").splitlines()
    for line in lines:
        checksum, name = line.split("  ", 1)
        require(sha256(CORE / name) == checksum, f"Core input changed: {name}")
    return dict(files=len(lines), compared_with_artifact=True, manifest_sha256=CORE_MANIFEST)


def build_design(method, rep):
    """Expand the archived six readings by worker index, leaving source values and nonces intact."""
    require(method in METHODS and rep in range(3), "无效的会话方案")
    design = read_json(CORE / "fixtures" / "protected_rounds.json")
    del design["weights"]  # The live reputation state determines each round's coefficients.
    design.update(workers=100, n_cap=100, method=method, session_timeout_seconds=900,
                  name=f"VIRA-SCALE-20261110-n100-r{rep}", resource_limits=dict(LIMITS))
    design["reports_integer"] = [[row[i % 6] for i in range(100)] for row in design["reports_integer"]]
    return design


def check_design(design, method, rep):
    """Cross-check every field against the published n=6 constructor and an independent 16+4 tiling."""
    from run_online_profile import session_design
    original = session_design(6, method, rep)
    original.update(workers=100, n_cap=100, name=f"VIRA-SCALE-20261110-n100-r{rep}",
                    resource_limits=LIMITS)
    original["reports_integer"] = [row * 16 + row[:4] for row in original["reports_integer"]]
    require(original == design, "读数、参考、nonce、密码参数或资源配置不符")
    require(len(design["reports_integer"]) == len(design["anchors"]) == len(design["nonces"]) == 6
            and len(set(design["nonces"])) == 6 and all(len(row) == 100 for row in design["reports_integer"])
            and design["rounds"] == 6 and design["b_cap"] == 2 and design["q_audit"] == 0.67
            and design["paillier_bits"] == 2048 and design["eta"] == 0.1
            and design["interval"] == [0, 10000] and design["tolerance"] == 2.0, "会话参数异常")


def check_lifecycle(session, design):
    """Require clean exits, complete readiness and safe native role filenames before opening logs."""
    roles = {"P", "A"} | {f"worker_{i}" for i in range(design["workers"])}
    require(session["task"] == design["name"] and not session["failure"]
            and not session["memory_sampling_errors"] and not session["terminated"]
            and not session["remaining_role_pids"] and session["exit_codes"] == [0] * len(roles),
            f"进程退出或资源采样异常 {session.get('failure') or session.get('memory_sampling_errors')}")
    require(len(session["roles"]) == len(roles)
            and {(r["role"], r["file"]) for r in session["roles"]} == {(r, r + ".json") for r in roles}
            and all(r["error"] is None for r in session["roles"]), "角色日志不完整")
    ready = session["readiness"]
    require(len(ready) == len(roles) and {r["role"] for r in ready} == roles
            and len(set(session["role_pids"])) == len(roles)
            and {r["pid"] for r in ready} == set(session["role_pids"]), "就绪角色或 PID 不完整")
    require(session["started_ns"] <= session["key_end_ns"] <= session["gate_open_ns"]
            < session["finished_ns"] and session["full_session_seconds"] ==
            (session["finished_ns"] - session["started_ns"]) / 1e9, "端到端时间边界不一致")


def check_budget(row, n):
    """Reject any missing report, duplicate selection or deviation from two audits per round."""
    require(row["released"] is True and row["lock"]["accepted_count"] == n
            and len(row["lock"]["reports"]) == len(row["decisions"]) == n
            and len(row["selected"]) == len(set(row["selected"])) == len(row["bits"]) == 2
            and all(type(bit) is int and bit in (0, 1) for bit in row["bits"]),
            f"第 {row['round'] + 1} 轮未满足全员准入与 k=2")


def check_anchor(record, event, source, design, t):
    """Verify the logged Ed25519 anchor and its original transcript without reapplying today's clock."""
    from carat.protocol.anchors import AnchorMessage
    from carat.crypto.signatures import verify
    fields = dict(record)
    for key in ("valid_from", "expires_at"):
        fields[key] = datetime.fromisoformat(fields[key])
    for key in ("signature", "signing_public_key"):
        fields[key] = bytes.fromhex(fields[key])
    anchor = AnchorMessage(**fields)
    require(anchor.task_id == design["name"] and anchor.round_index == source["round"] == t
            and anchor.a_t == design["anchors"][t] and anchor.delta_t == design["tolerance"]
            and event["beacon"] == design["nonces"][t]
            and anchor.canonical_bytes().hex() == event["source_message_hex"]
            and anchor.signature.hex() == event["source_signature"]
            and anchor.to_canonical_record() == source["anchor_record_hash"]
            and verify(anchor.canonical_bytes(), anchor.signature, anchor.signing_public_key),
            f"第 {t + 1} 轮参考签名或 nonce 不一致")


def check_worker_views(folder, design, rows, messages):
    """Match every worker's signed submission and local input to the platform's received frame and lock."""
    for i in range(design["workers"]):
        view = read_json(folder / f"worker_{i}.json")
        sent = {m["label"]: m["message"] for m in view["messages"] if m["direction"] == "send"}
        created = {e["round"]: e for e in view["events"] if e["event"] == "REPORT_CREATED"}
        require(view["role"] == f"worker_{i}" and len(created) == 6, "工人身份或轮次不符")
        for t, row in enumerate(rows):
            pid = row["pid_by_worker"][str(i)]
            require(sent[f"submission_{t}"] == messages[f"submission_{t}_{i}"]
                    and created[t]["canonical_integer"] == design["reports_integer"][t][i]
                    and created[t]["report_digest"] == dict(row["lock"]["reports"])[pid],
                    f"第 {t + 1} 轮工人 {i} 的本地记录、上传和平台锁定记录不一致")


def audit_transcript(folder, session, design):
    """Rebuild report digests and Merkle roots, check native proof decisions and time P from events."""
    from audit_reference import digest, lock_root
    from r5_online import OnlineRangeProof
    from session_wiring import decode_report
    p, a = read_json(folder / "P.json"), read_json(folder / "A.json")
    messages = {m["label"]: m["message"] for m in p["messages"]}
    replies = {m["label"]: m["message"] for m in a["messages"] if m["direction"] == "send"}
    requests = [m["message"] for m in a["messages"] if m["direction"] == "receive"]
    n, task = design["workers"], design["name"]
    require(len(messages) == len(p["messages"]) and len(replies) == 12, "重复消息或回执缺失")
    require(len(p["state"]["rounds"]) == len(session["source_events"]) == 6, "轮次不完整")
    require(requests == [messages[f"{phase}_request_{t}"] for t in range(6)
                         for phase in ("aggregate", "audit")] + [{"stop": True}], "P 与 A 的请求记录不一致")
    check_worker_views(folder, design, p["state"]["rounds"], messages)
    arguments = p["state"]["argument_config"]
    require(all(arguments.get(k) == design[k] for k in ("workers", "rounds", "method", "eta",
            "n_cap", "q_audit", "b_cap", "tolerance", "interval")), "平台参数与方案不一致")
    stages = []
    for t, row in enumerate(p["state"]["rounds"]):
        require(row["round"] == t, "轮次顺序异常")
        check_budget(row, n)
        events = [e for e in p["events"] if e["round"] == t]
        verified = [e for e in events if e["event"] == "REPORT_VERIFIED"]
        by_name = {e["event"]: e for e in events if e["event"] != "REPORT_VERIFIED"}
        require(len(verified) == n and len(events) == n + len(by_name), "验签事件数异常")
        records = {}
        for i, event in enumerate(verified):
            sub = messages[f"submission_{t}_{i}"]
            wire, = sub["reports"]
            report = decode_report(wire)
            pid = row["pid_by_worker"][str(i)]
            require(event["worker"] == i and event["accepted"] is True
                    and event["proof_verification_attempted"] is True and event["elapsed_ns"] > 0
                    and report.pid == event["pid"] == pid and report.round_id == t
                    and report.task_id == report.run_id == task and report.report_digest == event["report_digest"]
                    and OnlineRangeProof._parse_proof(report.range_proof)["protocol"] == SUITE
                    and sub["credential"] == messages[f"invitation_{t}_{i}"]["credential"],
                    f"第 {t + 1} 轮工人 {i} 的 R5 准入证据不符")
            records[pid] = (report.report_digest, digest({
                "domain": "VIRA-REPORT-REC", "report": wire, "credential": sub["credential"]["canonical_hex"],
                "credential_signature": sub["credential"]["signature"]}))
        locked = dict(row["lock"]["reports"])
        leaves = [(pid, records[pid][1], row["frozen"][pid]) for pid in sorted(records)]
        audit = by_name["AUDIT_READ"]
        require(len(locked) == n and locked == {pid: pair[0] for pid, pair in records.items()}
                and lock_root(task, t, leaves) == row["root"] == row["lock"]["root"]
                and audit["selected"] == row["selected"]
                and audit["report_digests"] == [locked[pid] for pid in row["selected"]], "锁定报告或抽查来源不符")
        for phase in ("aggregate", "audit"):
            label = f"{phase}_receipt_{t}"
            require(messages[label] == replies[label] and messages[f"{phase}_request_{t}"]["root"] == row["root"]
                    and len(bytes.fromhex(replies[label]["signature"])) == 64, "P 与 A 的回执记录不一致")
        request = messages[f"audit_request_{t}"]
        require(len(request["batch"]) == 2 and replies[f"audit_receipt_{t}"]["observations"] == row["bits"]
                and replies[f"aggregate_receipt_{t}"]["numerator"] == row["numerator"], "回执内容与锁定结果不符")
        check_anchor(request["source_record"], by_name["ANCHOR_FINALIZED"], session["source_events"][t], design, t)
        stages.append(dict(start_ns=by_name["WEIGHTS_FROZEN"]["ns"], end_ns=by_name["FUTURE_STATE_UPDATED"]["ns"],
                           platform_verify_wall_seconds=sum(e["elapsed_ns"] for e in verified) / 1e9))
    require(all(s["start_ns"] < s["end_ns"] for s in stages)
            and all(x["end_ns"] < y["start_ns"] for x, y in zip(stages, stages[1:])), "在线计时边界异常")
    return stages


def read_measurement(folder, design, checked):
    """Derive the published statistics directly from checked evidence, without writing any input file."""
    session = read_json(folder / "session.json")
    check_lifecycle(session, design)
    require(checked["passed"] is True and checked["checks"]
            and all(c["passed"] is True for c in checked["checks"]), "独立会话复核未通过")
    stages = audit_transcript(folder, session, design)
    ws = private = 0
    with (folder / "resource_samples.jsonl").open(encoding="utf-8") as samples:
        for line in samples:
            sample = json.loads(line)
            ws = max(ws, sample["tree_working_set_bytes"])
            private = max(private, sample["tree_private_usage_bytes"])
    require(ws == session["sampled_tree_peak_bytes"] > 0
            and private == session["sampled_tree_private_peak_bytes"] > 0, "原始采样与双峰值不一致")
    n = design["workers"]
    result = dict(n=n, method=design["method"], completed_rounds=6, accepted=6 * n, audits=12,
                  full_session_seconds=session["full_session_seconds"],
                  online_wall_seconds=(stages[-1]["end_ns"] - stages[0]["start_ns"]) / 1e9,
                  local_framed_send_bytes=checked["local_framed_send_bytes"], sampled_tree_peak_bytes=ws,
                  sampled_tree_private_peak_bytes=private,
                  report_verification_seconds=sum(s["platform_verify_wall_seconds"] for s in stages),
                  independent_checks=len(checked["checks"]))
    require(0 < result["online_wall_seconds"] <= result["full_session_seconds"]
            and result["local_framed_send_bytes"] > 0, "时间或通信量无效")
    if (folder / "cost.json").is_file():
        cost = read_json(folder / "cost.json")
        require(all(cost[k] == result[k] for k in result if k not in
                    ("sampled_tree_private_peak_bytes", "report_verification_seconds", "independent_checks"))
                and len(cost["rounds"]) == 6 and all(
                    r["accepted"] == n and r["audits"] == 2
                    and r["platform_verify_wall_seconds"] == s["platform_verify_wall_seconds"]
                    for r, s in zip(cost["rounds"], stages)), "原生 cost.json 与事件复算结果不同")
    return result


def session_files(folder):
    """List raw and derived session evidence, excluding the seal itself and interrupted atomic writes."""
    return [f for f in folder.iterdir() if f.is_file() and not f.name.startswith(".")
            and f.name != "SESSION_SHA256SUMS"]


def verify_session_folder(folder, design):
    """Verify one production folder on every pass, preserving earlier failed or partial attempts."""
    from verify_session import check_protected_session
    from measure_protected_scale import verify_and_summarize
    require(design["workers"] == 100 and read_json(folder / "design.json") == design, "会话输入不符")
    check_lifecycle(read_json(folder / "session.json"), design)
    seal = folder / "SESSION_SHA256SUMS"
    if seal.exists():
        require(manifest(folder, session_files(folder)) == seal.read_text(encoding="utf-8"), "会话文件校验和变化")
    validation = folder / "validation.json"
    if not validation.exists() and not (folder / "cost.json").exists() and not seal.exists():
        # The native writer is exclusive. It invokes verify_session before publishing cost.json.
        verify_and_summarize(folder, design)
        checked = read_json(validation)
    else:
        checked = check_protected_session(folder, design)
        if validation.exists():
            prior = read_json(validation)
            require(prior["passed"] and prior["checks"] == checked["checks"]
                    and prior["local_framed_send_bytes"] == checked["local_framed_send_bytes"],
                    "原始核验记录与重新核验不符")
        elif not seal.exists():
            save_json(validation, checked)
    result = read_measurement(folder, design, checked)
    if not seal.exists():
        save_json(folder / "verified_metrics.json", result)
        atomic_text(seal, manifest(folder, session_files(folder)))
    require(result == read_json(folder / "verified_metrics.json"), "重算指标与封存指标不一致")
    return result


def cost_statistics(rows, n, method):
    """Return extrema and medians for each measured quantity in seconds or binary MiB."""
    selected = [r for r in rows if r["n"] == n and r["method"] == method]
    require(len(selected) == 3 and len({r["id"] for r in selected}) == 3
            and all(r["accepted"] == 6 * n and r["audits"] == 12 for r in selected), "重复数或审计数不符")
    stats = {}
    for name, field, divisor in (("total_s", "full_session_seconds", 1), ("online_s", "online_wall_seconds", 1),
                                 ("avg_round_s", "online_wall_seconds", 6), ("admission_s", "report_verification_seconds", 1),
                                 ("sent_mib", "local_framed_send_bytes", MIB), ("working_mib", "sampled_tree_peak_bytes", MIB),
                                 ("private_mib", "sampled_tree_private_peak_bytes", MIB)):
        values = [r[field] / divisor for r in selected]
        require(all(math.isfinite(v) and v > 0 for v in values), f"无效统计值 {name}")
        stats[name] = dict(min=min(values), median=median(values), max=max(values))
    return stats


def table_row(rows, n, method):
    """Compute the same three-replicate medians and full-time range as check_online_results.py."""
    stats = cost_statistics(rows, n, method)
    row = dict(n=n, method=method, min_s=stats["total_s"]["min"], max_s=stats["total_s"]["max"])
    row.update({name: values["median"] for name, values in stats.items()})
    return row


def archived_table():
    """Reproduce four published rows from the twelve archived per-session costs before using them."""
    base = read_json(BASELINE)
    require(base["suite"] == SUITE and len(base["scale_sessions"]) == 12 and len(base["table"]) == 4,
            "历史 Table 7 规模或套件异常")
    rows = [table_row(base["scale_sessions"], n, method) for n in (6, 30) for method in METHODS]
    for row, old in zip(rows, base["table"]):
        require(all(row[key] == v or (key != "method" and abs(row[key] - v) <= 1e-8)
                    for key, v in old.items()), "历史 Table 7 复算失败")
    return rows
