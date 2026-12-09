"""Reconstruct Fig. 5 prefixes and memory minima from an existing six-session output tree.

No roles are started. INPUT is the directory containing n100_costs.json and the raw
role logs. OUTPUT must be a new file, normally under runs/ or outputs/.
"""
import argparse
import hashlib
import itertools
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from n100_evidence import SCHEDULE, check_design, check_lifecycle, read_json, require


def extract_session(folder, row):
    """Recover cumulative time from P and sent bytes from each sender, excluding the stop frame."""
    session = read_json(folder / "session.json")
    design = read_json(folder / "design.json")
    check_lifecycle(session, design)
    sends = {name: [0] * 6 for name in ("P", "A", "workers")}
    stop = 0
    digest = hashlib.sha256()
    for role in ["P", "A"] + [f"worker_{i}" for i in range(100)]:
        name = role + ".json"
        payload = (folder / name).read_bytes()
        digest.update(f"{name} {hashlib.sha256(payload).hexdigest()}\n".encode("ascii"))
        view = json.loads(payload)
        require(view["role"] == role and view["error"] is None, f"Invalid sender {role}")
        if role == "P":
            freeze, = [e["ns"] for e in view["events"] if e["event"] == "WEIGHTS_FROZEN" and e["round"] == 0]
            updates = [(e["round"], e["ns"]) for e in view["events"] if e["event"] == "FUTURE_STATE_UPDATED"]
        group = "workers" if role.startswith("worker_") else role
        for frame in view["wire"]:
            if frame["direction"] != "send":
                continue
            count = frame["actual_send_bytes"]
            require(count == frame["payload_bytes"] + frame["framing_bytes"], "Wire size mismatch")
            if frame["message"] == "stop":
                require(role == "P" and stop == 0, "Invalid shutdown")
                stop = count
                continue
            match = re.fullmatch(r"(?:invitation|lock_notice|aggregate_request|audit_request|aggregate_receipt|audit_receipt|submission|late_submission)_([0-5])(?:_\d+)?", frame["message"])
            require(match is not None, "Unknown send label")
            sends[group][int(match.group(1))] += count
    require([t for t, _ in updates] == list(range(6)), "Missing update")
    seconds = [(end - freeze) / 1e9 for t, end in updates]
    sizes = list(itertools.accumulate(map(sum, zip(*sends.values()))))
    require(seconds[-1] == row["online_wall_seconds"], "Time prefix disagrees with total")
    require(sizes[-1] + stop == row["local_framed_send_bytes"] and stop == 17, "Traffic mismatch")
    with (folder / "resource_samples.jsonl").open(encoding="utf-8") as stream:
        physical = [json.loads(line)["system"]["physical_available_bytes"] for line in stream]
    return dict(row, first_freeze_ns=freeze, state_update_ns=[t for _, t in updates],
                round_send_bytes=sends, prefix_online_seconds=seconds, prefix_socket_send_bytes=sizes,
                shutdown_send_bytes=stop, role_logs_digest=digest.hexdigest(),
                memory_samples=len(physical), min_available_bytes=min(physical))


def extract_all(root):
    """Read the scheduled records in order and return six compact trace projections."""
    data = read_json(root / "n100_costs.json")
    sessions = []
    for (label, method, rep), row in zip(SCHEDULE, data["scale_sessions"], strict=True):
        folder = (root / row["path"]).resolve()
        require(row["id"] == label and folder.is_relative_to(root.resolve()), "Unexpected result path")
        check_design(read_json(folder / "design.json"), method, rep)
        sessions.append(extract_session(folder, row))
    return dict(suite=data["suite"], scale_sessions=sessions)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    traces = extract_all(args.input)
    with args.output.open("x", encoding="utf8", newline="\n") as stream:
        json.dump(traces, stream, allow_nan=False, indent=2)
        stream.write("\n")
