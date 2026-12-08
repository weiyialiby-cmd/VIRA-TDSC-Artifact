"""Run the post-lock P/A operations from VIRA's Table 6 socket prototype.

Only the controller's fixture provisioning, role scheduling and instrumentation
are benchmark-specific. The production request schema, signed bytes, receipt
binding, source checks and Paillier arithmetic are imported from the prototype.
"""
import secrets
import time

from carat.crypto.signatures import sign, verify
import protected_workload as protected


def exchange_request(channel, request, platform_private_key, auditor_public_key, result_fields):
    """Exchange one D.6 signed request/receipt and verify the phase-specific response at P."""
    phase = request["phase"]
    request["signature"] = sign(protected.request_body(request), platform_private_key).hex()
    channel.send(request, phase + "_request")
    response = channel.receive(phase + "_receipt")
    unsigned = dict(response)
    signature = bytes.fromhex(unsigned.pop("signature"))
    if set(unsigned) != result_fields or not verify(protected.receipt_body(request, unsigned),
                                                     signature, auditor_public_key):
        raise ValueError(f"Invalid VIRA {phase} receipt")
    return unsigned


def run_platform(channel, fixture, public_backend, p_private, a_public):
    """Weight the locked ciphertexts, verify both receipts and restore worker-order bits.

    The native shuffle and re-randomization happen after aggregate publication.
    The end timestamp excludes the subsequent inverse permutation used by the
    controller's cross-protocol correctness check.
    """
    ciphertexts, weights = fixture["ciphertexts"], fixture["weights"]
    terms = [public_backend.scalar_mul(public_backend.deserialize(c), w)
             for c, w in zip(ciphertexts, weights, strict=True)]
    encrypted_sum = terms[0]
    for term in terms[1:]:
        encrypted_sum = public_backend.add(encrypted_sum, term)
    denominator = sum(weights)
    common = {key: fixture[key] for key in ("task_id", "round_id", "root", "selection_nonce")}
    common["denominator"] = denominator
    aggregate = protected.bind_fresh_aggregate({
        **common, "phase": "aggregate", "encrypted_sum": public_backend.serialize(encrypted_sum).hex(),
        "batch": [], "batch_hash": protected.fingerprint([]), "anchor": None, "source_record": None,
    }, public_backend)
    result = exchange_request(channel, aggregate, p_private, a_public, {"numerator", "aggregate"})
    numerator = result["numerator"]
    if result["aggregate"] != numerator / (fixture["scale"] * denominator):
        raise ValueError("VIRA aggregate receipt arithmetic mismatch")

    selected = fixture["selected_indices"]
    if not selected:
        channel.receipt_verified_ns = time.perf_counter_ns()
        return numerator, []
    batch_order = list(selected)
    secrets.SystemRandom().shuffle(batch_order)
    batch = [public_backend.serialize(public_backend.rerandomize(
        public_backend.deserialize(ciphertexts[index]))).hex() for index in batch_order]
    audit = {
        **common, "phase": "audit", "encrypted_sum": None, "encrypted_sum_sha256": None,
        "batch": batch, "batch_hash": protected.fingerprint(batch),
        "anchor": fixture["anchor"], "source_record": fixture["source_record"],
    }
    observations = exchange_request(channel, audit, p_private, a_public, {"observations"})["observations"]
    if len(observations) != len(batch_order) or any(type(bit) is not int or bit not in (0, 1)
                                                     for bit in observations):
        raise ValueError("Invalid VIRA audit bits")
    channel.receipt_verified_ns = time.perf_counter_ns()
    bit_by_index = dict(zip(batch_order, observations, strict=True))
    return numerator, [bit_by_index[i] for i in selected]


def send_receipt(channel, request, result, audit_private_key):
    """Sign the exact request digest and result using the original receipt authenticator."""
    signature = sign(protected.receipt_body(request, result), audit_private_key)
    channel.send({**result, "signature": signature.hex()}, request["phase"] + "_receipt")


def run_auditor(channel, fixture, secret_backend, a_private, p_public, source_public):
    """Serve one aggregate then at most one audit batch without P's worker IDs, weights or store."""
    task, round_id = fixture["task_id"], fixture["round_id"]
    scale, tolerance = fixture["scale"], fixture["tolerance"]
    request = channel.receive("aggregate_request")
    protected.validate_request(request, task, round_id, "aggregate", p_public)
    ciphertext = secret_backend.deserialize(bytes.fromhex(request["encrypted_sum"]))
    numerator = secret_backend.signed_decode(secret_backend.decrypt_residue(ciphertext))
    send_receipt(channel, request, {"numerator": numerator,
                                   "aggregate": numerator / (scale * request["denominator"])}, a_private)

    if fixture["k"]:
        request = channel.receive("audit_request")
        protected.validate_request(request, task, round_id, "audit", p_public)
        if len(request["batch"]) != fixture["k"]:
            raise ValueError("VIRA audit batch does not match this round's budget")
        anchor = protected.verify_anchor_source(request, task, round_id, tolerance, source_public)
        values = [secret_backend.signed_decode(secret_backend.decrypt_residue(
            secret_backend.deserialize(bytes.fromhex(wire_ciphertext)))) for wire_ciphertext in request["batch"]]
        send_receipt(channel, request, {"observations": [protected.audit_bit(value, anchor, scale, tolerance)
                                                        for value in values]}, a_private)
