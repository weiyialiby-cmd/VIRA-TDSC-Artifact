"""Validate paired protocol outputs and signed frame encodings without socket measurements."""
import json
from concurrent.futures import ThreadPoolExecutor
from queue import Queue

from bench_pa_results import check_plaintext_result, require


class MemoryEndpoint:
    """Move the native send/recv byte stream between two correctness-checking roles."""

    def __init__(self, incoming, outgoing):
        """Keep each direction in a separate queue and retain the bytes written for inspection."""
        self.incoming = incoming
        self.outgoing = outgoing
        self.pending = bytearray()
        self.written = bytearray()

    def send(self, data):
        """Deliver exactly the submitted bytes and return the accepted byte count."""
        packet = bytes(data)
        self.written.extend(packet)
        self.outgoing.put(packet)
        return len(packet)

    def recv(self, count):
        """Return at most count bytes or EOF if the peer finished or failed."""
        if not self.pending:
            packet = self.incoming.get(timeout=90)
            if packet is None:
                return b""
            self.pending.extend(packet)
        result = bytes(self.pending[:count])
        del self.pending[:count]
        return result

    def close_write(self):
        """Release a peer waiting for a frame after success or exception."""
        self.outgoing.put(None)


def parse_signed_stream(data):
    """Recover full, strictly canonical frames and Ed25519 signatures directly from sent bytes."""
    offset = 0
    frames = []
    while offset < len(data):
        require(len(data) - offset >= 4, "Truncated frame prefix")
        size = int.from_bytes(data[offset:offset + 4], "big")
        start, end = offset + 4, offset + 4 + size
        require(0 < size <= 8 * 1024 * 1024 and end <= len(data), "Invalid frame length")
        payload = bytes(data[start:end])
        message = json.loads(payload)
        canonical = json.dumps(message, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        require(canonical == payload, "Noncanonical frame encoding")
        signature = bytes.fromhex(message.pop("signature"))
        require(len(signature) == 64, "Invalid Ed25519 signature size")
        frames.append((message, signature, size + 4))
        offset = end
    return frames


def verify_transcript(method, p_stream, a_stream, p_ledger, a_ledger, oracle, p_public, a_public):
    """Independently verify signatures, lengths, message order and the two-share vectors."""
    from carat.crypto.signatures import verify
    import protected_workload
    import bench_pa_twoshare_online

    signatures = protected_workload if method == "vira" else bench_pa_twoshare_online
    requests = parse_signed_stream(p_stream)
    receipts = parse_signed_stream(a_stream)
    phases = ("aggregate", "audit") if oracle["k"] else ("aggregate",)
    require(len(p_ledger) == len(a_ledger) == 2 * len(phases), "Unexpected frame count")
    if oracle["k"]:
        aggregate, audit = (frame[0] for frame in requests)
        require(all(aggregate[field] == audit[field] for field in ("task_id", "round_id", "root", "selection_nonce")),
                "Audit frame refers to a different locked round")
        require(audit["anchor"] == oracle["reference"] and len(audit["batch"]) == oracle["k"],
                "Audit request differs from the shared reference or budget")
    events = []
    for index, (phase, request_frame, receipt_frame) in enumerate(zip(phases, requests, receipts, strict=True)):
        request, request_sig, request_bytes = request_frame
        receipt, receipt_sig, receipt_bytes = receipt_frame
        require(request["phase"] == phase, "Unexpected phase order")
        require(verify(signatures.request_body(request), request_sig, p_public), "Invalid P transcript signature")
        require(verify(signatures.receipt_body(request, receipt), receipt_sig, a_public), "Invalid A transcript signature")
        if method == "two_share" and phase == "aggregate":
            n = oracle["n"]
            require(len(request["coefficient_shares"]) == n, "Incomplete online weight-share vector")
            for differences in (request["masked_differences"], receipt["masked_differences"]):
                require(len(differences) == n and all(len(pair) == 2 for pair in differences),
                        "Incomplete online masked-difference vector")
        for j, (label, direction, size, sender, receiver) in enumerate((
                (phase + "_request", "P>A", request_bytes, p_ledger, a_ledger),
                (phase + "_receipt", "A>P", receipt_bytes, a_ledger, p_ledger))):
            send, receive = sender[2 * index + j], receiver[2 * index + j]
            require(send["message"] == receive["message"] == label
                    and send["actual_send_bytes"] == receive["actual_receive_bytes"] == size
                    and send["framing_bytes"] == receive["framing_bytes"] == 4
                    and send["payload_bytes"] == receive["payload_bytes"] == size - 4,
                    "Decoded stream differs from native framing ledger")
            events.append({"direction": direction, "label": label, "payload_bytes": size - 4,
                           "prefix_bytes": 4, "signature_bytes": 64, "encoded_bytes": size})
    return events


def run_local_pair(driver, executor, method, p_spec, a_spec, oracle, public, secret, p_keys, a_keys, source_public):
    """Drive the real P/A functions over queues and check the independently captured frames."""
    upstream, downstream = Queue(), Queue()
    p_end = MemoryEndpoint(downstream, upstream)
    a_end = MemoryEndpoint(upstream, downstream)
    p_channel, a_channel = driver.Channel(p_end), driver.Channel(a_end)

    def run_auditor():
        """Propagate peer shutdown even if the auditor rejects an input."""
        try:
            driver.run_auditor_step(a_channel, method, a_spec, secret, a_keys.private_key,
                                    p_keys.public_key, source_public)
        finally:
            a_end.close_write()

    auditor = executor.submit(run_auditor)
    try:
        platform = driver.run_platform_step(p_channel, method, p_spec, public, p_keys.private_key,
                                            a_keys.public_key, source_public, timed=False)
    finally:
        p_end.close_write()
        auditor.result(timeout=95)
    check_plaintext_result({**oracle, **platform})
    frames = verify_transcript(method, p_end.written, a_end.written, p_channel.ledger, a_channel.ledger,
                               oracle, p_keys.public_key, a_keys.public_key)
    return {"numerator": platform["numerator"], "audit_bits": list(platform["audit_bits"]),
            "selected_indices": list(platform["selected_indices"]), "frames": frames,
            "encoded_frame_bytes": sum(f["encoded_bytes"] for f in frames),
            "request_receipt_pairs": len(frames) // 2}


def check_configuration(p_specs, a_specs, oracles, secret_backend, p_keys, a_keys, source_public,
                        *, warmups=3, driver_module=None):
    """Check every warmup and repetition against plaintext and both role implementations without timing."""
    if driver_module is None:
        import bench_pa_twoshare_vs_vira as driver_module
    public = type(secret_backend)(secret_backend.public_key)
    pairs = []
    with ThreadPoolExecutor(max_workers=1) as auditor:
        for p_spec, a_spec, oracle in zip(p_specs, a_specs, oracles, strict=True):
            methods = {}
            for method in ("vira", "two_share"):
                methods[method] = run_local_pair(driver_module, auditor, method, p_spec, a_spec, oracle,
                                                 public, secret_backend, p_keys, a_keys, source_public)
            vira, share = methods["vira"], methods["two_share"]
            selected = vira["selected_indices"]
            require(selected == share["selected_indices"], "Selected worker indices differ between arms")
            readings, weights = oracle["readings"], oracle["weights"]
            expected_numerator = sum(v * w for v, w in zip(readings, weights, strict=True))
            expected_bits = [int(abs(readings[i] / oracle["scale"] - oracle["reference"]) <= oracle["tolerance"])
                             for i in selected]
            require(vira["numerator"] == share["numerator"] == expected_numerator, "Paired numerator mismatch")
            require(vira["audit_bits"] == share["audit_bits"] == expected_bits, "Paired verdict mismatch")
            pairs.append({**oracle, "warmup": oracle["round_index"] < warmups, "selected_indices": selected,
                          "expected_numerator": expected_numerator, "expected_audit_bits": expected_bits,
                          "methods": methods})
    return pairs
