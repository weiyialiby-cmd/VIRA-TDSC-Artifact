"""Two-share online benchmark using B.3's field and Beaver multiplication.

An offline fixture dealer produces fresh independent additive shares and triples.
The two online processes receive only their own shares. The transport supplies
the Table 6 signed-JSON framing environment. Admission, joint proofs, secure
triple generation and their traffic are outside this online lower bound.
"""
import hashlib
import secrets
import time

from carat.crypto.signatures import sign, verify
import protected_workload as native


# Appendix B.3's design.json field; the benchmark's unsigned numerator fits it.
FIELD_PRIME = 2**31 - 1
MAX_READING = 10000
MAX_WEIGHT = 1000
REQUEST_DOMAIN = b"VIRA-B3-PA-REQUEST\x00"
RECEIPT_DOMAIN = b"VIRA-B3-PA-RECEIPT\x00"
COMMON_FIELDS = {"task_id", "round_id", "root", "selection_nonce", "phase"}
AGGREGATE_REQUEST_FIELDS = COMMON_FIELDS | {"coefficient_shares", "masked_differences"}
AUDIT_REQUEST_FIELDS = COMMON_FIELDS | {"batch", "batch_hash", "anchor", "source_record"}


def prepare_shares(readings, weights):
    """Deal fresh random report shares and triples to disjoint P/A fixtures before timing.

    Sorting fresh per-round handles hides the incoming worker order at A. P keeps
    the identity mapping; A receives only task-local slots and its own shares.
    """
    if (not 0 < len(readings) == len(weights)
            or any(type(y) is not int or not 0 <= y <= MAX_READING for y in readings)
            or any(type(w) is not int or not 1 <= w <= MAX_WEIGHT for w in weights)
            or sum(weights) * MAX_READING >= FIELD_PRIME):
        raise ValueError("Inputs do not fit the B.3 field and admitted report range")
    handles = [secrets.token_hex(16) for _ in readings]
    if len(set(handles)) != len(handles):
        raise RuntimeError("Duplicate one-round receipt handle")
    p_slots, a_slots, p_by_worker, a_by_handle = [], [], {}, {}
    for worker in sorted(range(len(readings)), key=handles.__getitem__):
        handle = handles[worker]
        y_a = secrets.randbelow(FIELD_PRIME)
        y_p = (readings[worker] - y_a) % FIELD_PRIME
        u, v, u_p, v_p, c_p = (secrets.randbelow(FIELD_PRIME) for _ in range(5))
        p_slots.append((worker, y_p, u_p, v_p, c_p))
        a_slots.append((y_a, (u-u_p) % FIELD_PRIME, (v-v_p) % FIELD_PRIME,
                        (u*v-c_p) % FIELD_PRIME))
        p_by_worker[worker] = (handle, y_p)
        a_by_handle[handle] = y_a
    return ({"slots": p_slots, "by_worker": p_by_worker},
            {"slots": a_slots, "by_handle": a_by_handle})


def request_body(payload):
    """Serialize every unsigned B.3 request field with a distinct signing domain."""
    return REQUEST_DOMAIN + native.canonical(payload)


def receipt_body(request, result):
    """Bind each signed result to the hash of its complete unsigned request, as in D.6."""
    return RECEIPT_DOMAIN + hashlib.sha256(request_body(request)).digest() + native.canonical(result)


def exchange(channel, request, p_private, a_public, result_fields):
    """Send a signed request and verify the matching signed result before using its values."""
    phase = request["phase"]
    signed = {**request, "signature": sign(request_body(request), p_private).hex()}
    channel.send(signed, phase + "_request")
    result = dict(channel.receive(phase + "_receipt"))
    signature = bytes.fromhex(result.pop("signature"))
    if set(result) != result_fields or not verify(receipt_body(request, result), signature, a_public):
        raise ValueError("Unexpected or unauthenticated two-share receipt")
    return result


def receive_request(channel, fixture, phase, p_public, fields):
    """Check the exact request schema, round, phase and platform signature."""
    request = dict(channel.receive(phase + "_request"))
    signature = bytes.fromhex(request.pop("signature"))
    if (set(request) != fields or request["phase"] != phase
            or request["task_id"] != fixture["task_id"] or request["round_id"] != fixture["round_id"]
            or not verify(request_body(request), signature, p_public)):
        raise ValueError("Unexpected or unauthenticated two-share request")
    return request


def send_receipt(channel, request, result, a_private):
    """Sign the complete result and the pending request digest with A's own key."""
    signed = {**result, "signature": sign(receipt_body(request, result), a_private).hex()}
    channel.send(signed, request["phase"] + "_receipt")


def valid_element(value):
    """Return whether the JSON value is an integer in the canonical B.3 field range."""
    return type(value) is int and 0 <= value < FIELD_PRIME


def validate_differences(differences, count):
    """Check that each accepted report has exactly two valid masked opening elements."""
    if (not isinstance(differences, list) or len(differences) != count
            or any(not isinstance(pair, list) or len(pair) != 2
                   or not all(valid_element(x) for x in pair) for pair in differences)):
        raise ValueError("Malformed two-share masked differences")


def run_platform(channel, fixture, p_shares, p_private, a_public):
    """Execute P's local coefficient sharing, online Beaver products and optional audit.

    The first request coalesces coefficient shares and P's masked differences.
    The first response coalesces A's masked differences and its numerator share.
    P never sends its clear coefficients or receives A's report shares.
    """
    common = {key: fixture[key] for key in ("task_id", "round_id", "root", "selection_nonce")}
    p_differences, w_at_a = [], []
    for worker, y_p, u_p, v_p, _ in p_shares["slots"]:
        w_a = secrets.randbelow(FIELD_PRIME)
        w_at_a.append(w_a)
        w_p = (fixture["weights"][worker] - w_a) % FIELD_PRIME
        p_differences.append([(y_p-u_p) % FIELD_PRIME, (w_p-v_p) % FIELD_PRIME])
    aggregate = {**common, "phase": "aggregate", "masked_differences": p_differences,
                 "coefficient_shares": w_at_a}
    result = exchange(channel, aggregate, p_private, a_public, {"masked_differences", "numerator_share"})
    a_differences, a_total = result["masked_differences"], result["numerator_share"]
    validate_differences(a_differences, len(p_differences))
    if not valid_element(a_total):
        raise ValueError("Invalid numerator share")
    p_total = 0
    for (_, _, u_p, v_p, c_p), (dp, ep), (da, ea) in zip(
            p_shares["slots"], p_differences, a_differences, strict=True):
        d, e = (dp+da) % FIELD_PRIME, (ep+ea) % FIELD_PRIME
        # Assign the public cross term to P exactly once, as in B.3.
        p_total += (c_p + d*v_p + e*u_p + d*e) % FIELD_PRIME
    numerator = (p_total + a_total) % FIELD_PRIME
    denominator = sum(fixture["weights"])
    released_mean = numerator / (fixture["scale"] * denominator)
    if not 0 <= released_mean <= MAX_READING / fixture["scale"]:
        raise ValueError("Reconstructed mean outside the admitted range")
    selected = fixture["selected_indices"]
    if not selected:
        channel.receipt_verified_ns = time.perf_counter_ns()
        return numerator, []
    order = list(range(len(selected)))
    secrets.SystemRandom().shuffle(order)
    batch = [list(p_shares["by_worker"][selected[j]]) for j in order]
    request = {**common, "phase": "audit", "batch": batch, "batch_hash": native.fingerprint(batch),
               "anchor": fixture["anchor"], "source_record": fixture["source_record"]}
    audit = exchange(channel, request, p_private, a_public, {"observations"})
    observations = audit["observations"]
    if (not isinstance(observations, list) or len(observations) != len(order)
            or any(type(z) is not int or z not in (0, 1) for z in observations)):
        raise ValueError("Invalid audit outcome count or encoding")
    channel.receipt_verified_ns = time.perf_counter_ns()
    ordered_bits = [None] * len(order)
    for position, bit in zip(order, observations, strict=True):
        ordered_bits[position] = bit
    return numerator, ordered_bits


def run_auditor(channel, fixture, a_shares, a_private, p_public, source_public):
    """Process one trusted-admission lock using only A's report shares and triple shares."""
    aggregate = receive_request(channel, fixture, "aggregate", p_public, AGGREGATE_REQUEST_FIELDS)
    n = len(a_shares["slots"])
    validate_differences(aggregate["masked_differences"], n)
    coefficients = aggregate["coefficient_shares"]
    if not isinstance(coefficients, list) or len(coefficients) != n or not all(map(valid_element, coefficients)):
        raise ValueError("Invalid coefficient share vector")
    a_differences = []
    a_total = 0
    for (y_a, u_a, v_a, c_a), w_a, (dp, ep) in zip(
            a_shares["slots"], coefficients, aggregate["masked_differences"], strict=True):
        da, ea = (y_a-u_a) % FIELD_PRIME, (w_a-v_a) % FIELD_PRIME
        a_differences.append([da, ea])
        d, e = (dp+da) % FIELD_PRIME, (ep+ea) % FIELD_PRIME
        a_total += (c_a + d*v_a + e*u_a) % FIELD_PRIME
    send_receipt(channel, aggregate, {"masked_differences": a_differences,
                                     "numerator_share": a_total % FIELD_PRIME}, a_private)
    if not fixture["k"]:
        return
    audit = receive_request(channel, fixture, "audit", p_public, AUDIT_REQUEST_FIELDS)
    if any(audit[key] != aggregate[key] for key in ("root", "selection_nonce")):
        raise ValueError("Audit does not refer to the released lock")
    batch = audit["batch"]
    if (not isinstance(batch, list) or len(batch) != fixture["k"]
            or any(not isinstance(pair, list) or len(pair) != 2 or
                   not isinstance(pair[0], str) or pair[0] not in a_shares["by_handle"]
                   or not valid_element(pair[1]) for pair in batch)
            or len({pair[0] for pair in batch}) != len(batch)
            or audit["batch_hash"] != native.fingerprint(batch)):
        raise ValueError("Invalid locked receipt handles or audit shares")
    anchor = native.verify_anchor_source(audit, fixture["task_id"], fixture["round_id"],
                                         fixture["tolerance"], source_public)
    values = [(a_shares["by_handle"][handle] + y_p) % FIELD_PRIME for handle, y_p in batch]
    if any(y > MAX_READING for y in values):
        raise ValueError("Reconstructed audit reading outside the admitted range")
    bits = [native.audit_bit(y, anchor, fixture["scale"], fixture["tolerance"]) for y in values]
    send_receipt(channel, audit, {"observations": bits}, a_private)
