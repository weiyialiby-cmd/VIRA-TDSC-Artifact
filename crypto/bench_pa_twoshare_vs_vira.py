"""Paired post-lock VIRA/Two-share measurement over local sockets.

Use --output-dir for new results. --check-only uses in-memory frame streams
and produces no latency or network measurement.
"""
import argparse
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import inspect
import json
import multiprocessing as mp
from pathlib import Path
import platform
import socket
import ssl
import sys
import time
import traceback

from run_online_profile import select_suite

select_suite()
import cryptography
from cryptography.hazmat.backends.openssl.backend import backend as crypto_provider
from carat.core.types import AnchorStatus
from carat.crypto.signatures import sign
from carat.protocol.anchors import AnchorManager, AnchorMessage
from carat.protocol.selection import AuditSelector
import protected_workload as native
from socket_frames import preflight_loopback, receive_frame, send_frame
import bench_pa_twoshare_online as two_share
import bench_pa_vira_online as vira
from bench_pa_results import check_plaintext_result, write_check_results, write_results


SCRIPTS = Path(__file__).resolve().parent
FIXTURE = SCRIPTS / "fixtures/protected_rounds.json"
METHODS = ("vira", "two_share")


class Channel:
    """Use the D.6 codec and retain its measured socket send/receive lengths."""

    def __init__(self, connection):
        """Attach one duplex endpoint to an empty native byte ledger."""
        self.connection = connection
        self.ledger = []
        self.receipt_verified_ns = None

    def send(self, message, label):
        """Serialize and send exactly one native signed message frame."""
        send_frame(self.connection, message, self.ledger, label)

    def receive(self, label):
        """Read, count and decode one native length-prefixed message."""
        return receive_frame(self.connection, self.ledger, label)


def load_inputs():
    """Recover the archived six-round integer inputs, references and worker-aligned weights."""
    data = json.loads(FIXTURE.read_bytes())
    if (data["rounds"] != 6 or len(data["weights"]) != 6 or
            data["paillier_bits"] != 2048 or data["q_y"] != 100):
        raise ValueError("Unexpected synthetic workload profile")
    return data


def make_ciphertext_bank(data, max_size, count, public_backend):
    """Encrypt each fixed archived reading/worker slot once before either online method runs."""
    return [[public_backend.serialize(public_backend.encrypt_integer(row[i % len(row)]))
             for i in range(max_size)]
            for row in data["reports_integer"][:min(count, data["rounds"])]]


def make_config(n, k, data, bank, source_keys, seed, warmups, measurements):
    """Provision fresh per-round B.3 states, fixed VIRA ciphertexts and a controller-only oracle.

    The fixture substitutes a digest of each admitted ciphertext for the digest
    of its full client proof/credential record. The native ordered lock and
    native post-lock selector use those digests. Both methods consume the same
    selection, with their own signed request root for their actual store.
    """
    p_specs, a_specs, oracles = [], [], []
    task = f"VIRA-PA-n{n}-k{k}-s{seed}"
    for t in range(warmups + measurements):
        archived = t % data["rounds"]
        positions = [i % data["workers"] for i in range(n)]
        readings = [data["reports_integer"][archived][i] for i in positions]
        weights = [data["weights"][archived][i] for i in positions]
        ciphertexts = bank[archived][:n]
        p_shares, a_shares = two_share.prepare_shares(readings, weights)
        pids = [native.digest([task, t, "pid", i])[:32] for i in range(n)]
        leaves = [(pid, hashlib.sha256(c).hexdigest(), w)
                  for pid, c, w in zip(pids, ciphertexts, weights, strict=True)]
        root = native.lock_root(task, t, leaves)
        share_leaves = []
        for i, (pid, weight) in enumerate(zip(pids, weights, strict=True)):
            handle, y_p = p_shares["by_worker"][i]
            receipt = native.digest(["B.3-admitted-pair", handle, y_p, a_shares["by_handle"][handle]])
            share_leaves.append((pid, receipt, weight))
        share_root = native.lock_root(task, t, share_leaves)
        now = datetime.now(timezone.utc)
        anchor = AnchorMessage(task, t, data["anchors"][archived], data["tolerance"],
                               "local-fixture", "fixed-round", "external-fixture-source", b"",
                               source_keys.public_key, run_id=task, data_root="a-effect-fixed-input",
                               valid_from=now-timedelta(minutes=1), expires_at=now+timedelta(minutes=10))
        anchor = replace(anchor, signature=sign(anchor.canonical_bytes(), source_keys.private_key))
        common = dict(task_id=task, round_id=t, scale=data["q_y"], tolerance=data["tolerance"], k=k)
        p_specs.append(({**common, "anchor_message":anchor, "root":root, "share_root":share_root,
                         "beacon":native.digest([seed, t, data["nonces"][archived]]),
                         "q_audit":data["q_audit"], "pids":pids, "weights":weights,
                         "ciphertexts":ciphertexts}, p_shares))
        a_specs.append((common, a_shares))
        oracles.append(dict(n=n, k=k, round_index=t, readings=readings, weights=weights,
                            reference=anchor.a_t, tolerance=common["tolerance"], scale=common["scale"]))
    return p_specs, a_specs, oracles


def run_platform_step(channel, method, p_spec, public_backend, p_private, a_public, source_public, timed=False):
    """Time P from the locked fixture through source/selection and the final verified receipt."""
    common, shares = p_spec
    channel.receipt_verified_ns = None
    start = time.perf_counter_ns() if timed else None
    task, t = common["task_id"], common["round_id"]
    anchor = common["anchor_message"]
    state = AnchorManager(task, t, source_public, run_id=task, data_root="a-effect-fixed-input").process_anchor(anchor)
    if state.status != AnchorStatus.VALID_ANCHOR:
        raise ValueError("Invalid source record at P")
    value = native.checked_anchor(anchor.a_t, anchor.delta_t, common["tolerance"])
    selection = AuditSelector(task, t, common["q_audit"], common["k"]).select(
        common["pids"], common["root"], state, common["beacon"])
    selected = [common["pids"].index(pid) for pid in selection.selected_pids]
    if len(selected) != common["k"]:
        raise ValueError("Realized audit count disagrees with requested configuration")
    fixture = {**common, "selection_nonce":selection.audit_seed, "selected_indices":selected,
               "source_record":native.encode_anchor(anchor), "anchor":value}
    if method == "vira":
        numerator, bits = vira.run_platform(channel, fixture, public_backend, p_private, a_public)
    else:
        fixture["root"] = common["share_root"]
        numerator, bits = two_share.run_platform(channel, fixture, shares, p_private, a_public)
    result = dict(numerator=numerator, audit_bits=bits, selected_indices=selected, selection_root=common["root"])
    if timed:
        result["elapsed_ns"] = channel.receipt_verified_ns - start
    return result


def run_auditor_step(channel, method, a_spec, secret_backend, a_private, p_public, source_public):
    """Run A with only its own protocol's pre-provisioned state and the trusted source key."""
    common, shares = a_spec
    if method == "vira":
        vira.run_auditor(channel, common, secret_backend, a_private, p_public, source_public)
    else:
        two_share.run_auditor(channel, common, shares, a_private, p_public, source_public)


def run_role(role, method, connection, control, specs, paillier_material, private, peer, source):
    """Serve one method in a persistent spawned role; use a separate pipe for start/results."""
    try:
        connection.settimeout(90)
        backend = None
        if paillier_material is not None:
            backend = native.crypto_dependencies().PaillierBackend(*paillier_material)
        channel = Channel(connection)
        control.send(("ready", None))
        for t, spec in enumerate(specs):
            channel.ledger.clear()
            if role == "P":
                if control.recv() != t:
                    raise ValueError("Controller round mismatch")
                result = run_platform_step(channel, method, spec, backend, private, peer, source, timed=True)
            else:
                run_auditor_step(channel, method, spec, backend, private, peer, source)
                result = {}
            control.send(("ok", (result, channel.ledger)))
    except BaseException:
        control.send(("error", traceback.format_exc()))
        raise
    finally:
        connection.close()
        control.close()


def read_role(control, expected):
    """Check a bounded out-of-band role reply and surface child errors to the controller."""
    if not control.poll(120):
        raise TimeoutError(f"No role response while waiting for {expected}")
    kind, payload = control.recv()
    if kind != expected:
        raise RuntimeError(f"Role returned {kind} while waiting for {expected}: {payload}")
    return payload


def match_frames(p_ledger, a_ledger):
    """Independently reconcile each real socket send with the peer's corresponding receive."""
    events = []
    for p, a in zip(p_ledger, a_ledger, strict=True):
        sender, receiver = (p, a) if p["direction"] == "send" else (a, p)
        if (sender["direction"] != "send" or receiver["direction"] != "receive"
                or p["message"] != a["message"] or p["payload_bytes"] != a["payload_bytes"]
                or sender["actual_send_bytes"] != receiver["actual_receive_bytes"]
                or sender["actual_send_bytes"] != p["payload_bytes"] + 4):
            raise ValueError("P/A frame accounting mismatch")
        events.append(dict(direction="P>A" if sender is p else "A>P", label=p["message"],
                           bytes=sender["actual_send_bytes"], payload_bytes=p["payload_bytes"]))
    directions = [e["direction"] for i, e in enumerate(events)
                  if i == 0 or e["direction"] != events[i-1]["direction"]]
    if directions != ["P>A", "A>P"] * (len(directions)//2):
        raise ValueError("Incomplete request/receipt flights")
    return events, len(directions)//2


def measure_config(p_specs, a_specs, oracles, secret, p_keys, a_keys, source_public):
    """Alternate paired methods on four isolated persistent processes with a private socketpair each."""
    ctx = mp.get_context("spawn")
    controls, processes, rows = {}, [], []
    try:
        for method in METHODS:
            p_socket, a_socket = socket.socketpair()
            try:
                p_inputs = [({k:v for k,v in common.items() if k != ("share_root" if method == "vira"
                                                                      else "ciphertexts")},
                             None if method == "vira" else shares) for common, shares in p_specs]
                a_inputs = [(common, None if method == "vira" else shares) for common, shares in a_specs]
                role_args = (("P",p_socket,p_inputs,(secret.public_key,),p_keys.private_key,a_keys.public_key),
                             ("A",a_socket,a_inputs,(secret.public_key,secret.private_key),a_keys.private_key,p_keys.public_key))
                for role, conn, specs, material, private, peer in role_args:
                    parent, child = ctx.Pipe()
                    controls[method,role] = parent
                    proc = ctx.Process(target=run_role, name=f"{method}-{role}",
                                       args=(role,method,conn,child,specs,material if method == "vira" else None,
                                             private,peer,source_public))
                    try:
                        proc.start()
                        processes.append(proc)
                    finally:
                        child.close()
            finally:
                p_socket.close()
                a_socket.close()
        for control in controls.values():
            read_role(control, "ready")
        for t, oracle in enumerate(oracles):
            # Alternate which treatment goes first; keep each role's rounds chronological.
            order = METHODS if (t + oracle["k"]) % 2 == 0 else METHODS[::-1]
            pair = []
            for position, method in enumerate(order, start=1):
                controls[method,"P"].send(t)
                result, p_ledger = read_role(controls[method,"P"], "ok")
                _, a_ledger = read_role(controls[method,"A"], "ok")
                events, trips = match_frames(p_ledger, a_ledger)
                result["fixture_id"] = native.digest([oracle, result.pop("selection_root"), result["selected_indices"]])
                row = dict(**oracle, **result, method=method, frame_events=events, round_trips=trips, order=position)
                check_plaintext_result(row)
                pair.append(row)
            if any(pair[0][key] != pair[1][key] for key in ("fixture_id","numerator","audit_bits")):
                raise AssertionError("Paired VIRA/two-share inputs or outputs disagree")
            rows.extend(pair)
        for proc in processes:
            proc.join(20)
            if proc.exitcode != 0:
                raise RuntimeError(f"{proc.name} incomplete, exit code {proc.exitcode}")
        return rows
    finally:
        for control in controls.values():
            control.close()
        for proc in processes:
            if proc.is_alive():
                proc.terminate()
            proc.join()
            proc.close()


def environment_metadata(args):
    """Record reproducible fixtures, executable, CPU/platform and imported crypto versions."""
    sources = [FIXTURE, Path(__file__), Path(native.__file__),
               Path(vira.__file__), Path(two_share.__file__), SCRIPTS/"bench_pa_results.py",
               SCRIPTS/"bench_pa_local_check.py", SCRIPTS/"run_online_profile.py"]
    sources.extend(Path(inspect.getfile(obj)) for obj in
                   (send_frame, native.lock_root, AnchorManager, AuditSelector, sign,
                    native.crypto_dependencies().PaillierBackend))
    hashes = {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sources}
    if args.check_only:
        timing = "Untimed independent correctness and signed-frame checks using in-process byte queues."
        wire = "Serialized signed native frames, with four-byte prefixes; no socket transport measurements."
        order = "VIRA then Two-share within each checked pair."
    else:
        timing = "Persistent spawn processes; P starts at locked inputs, includes checking the provided source and native selection, stops at verified final receipt. Control pipes, truth checks and setup are outside timing."
        wire = "Native socketpair with canonical JSON and four-byte prefix; independently reconcile actual sender/receiver byte counts. Excludes transport headers."
        order = "Alternate first method by round and k; chronological within each method."
    return dict(seed=args.seed, python=sys.version, python_ssl=ssl.OPENSSL_VERSION,
                cryptography_openssl=crypto_provider.openssl_version_text(),
                cryptography=cryptography.__version__, os=platform.platform(), processor=platform.processor(),
                paillier_bits=2048, two_share_field=two_share.FIELD_PRIME, sha256=hashes,
                fixture=str(FIXTURE.relative_to(SCRIPTS)), utc=datetime.now(timezone.utc).isoformat(),
                source="Archived A-History reports, weights and references cycle through six rows; workers tile each row. Each fixed workload slot is encrypted once per invocation. One fresh Paillier keypair and three fresh Ed25519 keypairs per invocation; online rerandomization and independent per-round B.3 shares/triples use OS randomness. The seed fixes pseudonyms and beacons. Fresh ciphertexts and signed, time-bound anchors also affect the native selector, so realized indices can change on rerun. Indices are identical within each pair and are recorded.",
                lock="Native lock_root over benchmark ciphertext or share-receipt digests with authorized weights. Native selector uses the VIRA root in both arms. Client proof, upload and credential handling are outside the experiment.",
                timing=timing, wire=wire,
                scope="Two-share online lower bound: pre-admitted inputs and n fresh offline triples, no client joint proofs or secure preprocessing.",
                method_order=order)


def main():
    """Run the requested matrix and write measurements only after all paired checks pass."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--sizes", nargs="+", type=int, choices=(6,30,100), default=[6,30,100])
    parser.add_argument("--audit-counts", nargs="+", type=int, choices=(1,2), default=[1,2])
    parser.add_argument("--warmups", type=int, default=3)
    parser.add_argument("--measurements", type=int, default=30)
    parser.add_argument("--seed", type=int, default=314159)
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args()
    if args.warmups < 0 or args.measurements < 1 or len(set(args.sizes)) != len(args.sizes) or len(set(args.audit_counts)) != len(args.audit_counts):
        parser.error("Specify unique sizes and audit counts, at least one measurement, and nonnegative warm-ups")
    if not args.check_only:
        preflight_loopback()
    metadata = environment_metadata(args)
    api = native.crypto_dependencies()
    data = load_inputs()
    secret = api.PaillierBackend.generate_keypair(bits=data["paillier_bits"])
    p_keys, a_keys, source_keys = [api.generate_keypair() for _ in range(3)]
    public = api.PaillierBackend(secret.public_key)
    bank = make_ciphertext_bank(data, max(args.sizes), args.warmups+args.measurements, public)
    configurations = [(n,k) for n in args.sizes for k in args.audit_counts]
    records = []
    for n,k in configurations:
        cases = make_config(n,k,data,bank,source_keys,args.seed,args.warmups,args.measurements)
        if args.check_only:
            from bench_pa_local_check import check_configuration
            records.extend(check_configuration(*cases,secret,p_keys,a_keys,source_keys.public_key,
                                               warmups=args.warmups, driver_module=sys.modules[__name__]))
        else:
            records.extend(measure_config(*cases,secret,p_keys,a_keys,source_keys.public_key))
        print(f"n={n} k={k}: {args.warmups+args.measurements} pairs verified", flush=True)
    if args.check_only:
        write_check_results(args.output_dir,records,metadata,args.warmups,args.measurements,configurations)
    else:
        write_results(args.output_dir,records,metadata,args.warmups,args.measurements,configurations)


if __name__ == "__main__":
    main()
