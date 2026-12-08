"""Shared report serialization, process evidence and ciphertext freshness helpers."""

import copy
import hashlib
import json
from pathlib import Path
import time

from socket_frames import crypto_dependencies, receive_frame, send_frame

def canonical(value):
    """Encode bounded JSON structures deterministically for context signatures and hashes."""
    return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()


def fingerprint(value):
    """Hash a JSON value for evidence binding without changing its numerical meaning."""
    return hashlib.sha256(canonical(value)).hexdigest()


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


def send(connection, message, wire, transcript, label):
    """Retain the exact sent JSON and count existing length-framed local socket bytes."""
    send_frame(connection, message, wire, label)
    transcript.append({'direction': 'send', 'label': label, 'message': copy.deepcopy(message)})


def receive(connection, wire, transcript, label):
    """Retain the exact decoded input; timeouts and malformed frames propagate as failure."""
    message = receive_frame(connection, wire, label)
    transcript.append({'direction': 'receive', 'label': label, 'message': copy.deepcopy(message)})
    return message


def finish_role(role, destination, output, events, transcript, wire, error, state):
    """Write one role-owned evidence file and notify the controller; preserve failures too."""
    record = {'role': role, 'events': events, 'messages': transcript, 'wire': wire,
              'error': error, 'state': state}
    target = Path(destination) / (role + '.json')
    with target.open('x', encoding='utf-8') as handle:
        json.dump(record, handle, indent=2, ensure_ascii=False)
    output.put({'role': role, 'error': error, 'file': target.name})


def bind_fresh_aggregate(message, backend):
    """Rerandomize a serialized aggregate with fresh Enc(0), returning a hash-bound request.

    The plaintext, denominator, lock root and audit batch are unchanged. Invalid
    serialization raises before sending; this function never has a private key.
    """
    amended = dict(message)
    ciphertext = backend.deserialize(bytes.fromhex(message['encrypted_sum']))
    amended['encrypted_sum'] = backend.serialize(backend.rerandomize(ciphertext)).hex()
    amended['encrypted_sum_sha256'] = hashlib.sha256(bytes.fromhex(amended['encrypted_sum'])).hexdigest()
    return amended
