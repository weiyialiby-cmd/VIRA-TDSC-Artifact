"""Original report codec and per-message platform handler extracted from the session implementation."""
from dataclasses import asdict
from types import SimpleNamespace
import time


def crypto_dependencies():
    """Load only the controlled snapshot's crypto/protocol modules, never an experimental runner."""
    from carat.crypto.paillier_backend import PaillierBackend
    from carat.crypto.ciphertext_bound_range_proof import CiphertextBoundRangeProofPrototype
    from carat.crypto.signatures import generate_keypair,verify
    from carat.protocol.protected_reports import create_signed_encrypted_report,ProtectedReportAdmission,SignedEncryptedReport
    from carat.protocol.receipts import create_aggregate_receipt_signature,create_audit_receipt_signature
    from carat.io.canonical import canonical_serialize
    return SimpleNamespace(**locals())


def report_wire(report):
    """Serialize the existing signed-report dataclass; no weight or plaintext field is added."""
    return {k: v.hex() if isinstance(v, bytes) else v for k, v in vars(report).items()}


def decode_report(message):
    """Reject unknown report fields through the existing constructor before admission."""
    api = crypto_dependencies()
    message = dict(message)
    for field in ('ciphertext', 'commitment', 'range_proof', 'signature'):
        message[field] = bytes.fromhex(message[field])
    return api.SignedEncryptedReport(**message)


def stamp(events, name, round_index, **fields):
    """Append an ordered monotonic event; payload contains only this role's actual view."""
    events.append({'event': name, 'round': round_index, 'ns': time.perf_counter_ns(), **fields})

def verify_one_message(message, credential, platform_keys, registry, t, i, admission):
    """Run the original post-receive credential checks and one-report admission; return decisions and events."""
    accepted, decisions, events = {}, [], []
    expected_credential = {'canonical_hex':credential.canonical_bytes().hex(),'signature':credential.signature.hex()}
    credential_ok = (message['credential'] == expected_credential and
        credential.verify_signature(platform_keys.public_key) and not credential.is_expired() and
        registry.is_pid_unique_in_round(credential.pid, t))
    for wire_report in message['reports']:
        begin = time.perf_counter_ns()
        try:
            report = decode_report(wire_report)
        except (TypeError, ValueError, KeyError) as failure:
            decisions.append({'worker':i,'accepted':False,'reason':'REPORT_SCHEMA','detail':str(failure)})
            continue
        if not credential_ok or report.pid != credential.pid:
            decisions.append({'worker':i,'accepted':False,'reason':'CREDENTIAL_CONTEXT'})
            continue
        outcome = admission.verify_batch([report])
        decision = asdict(outcome.results[0]); decision['worker']=i
        decisions.append(decision)
        if decision['accepted']: accepted[report.pid] = report
        stamp(events, 'REPORT_VERIFIED', t, elapsed_ns=time.perf_counter_ns()-begin, **decision)
    return accepted, decisions, events
