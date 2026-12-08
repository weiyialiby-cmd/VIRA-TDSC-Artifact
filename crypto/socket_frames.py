"""Canonical JSON frames and the public protocol dependency loader."""

import json
import socket
import sys
from types import SimpleNamespace

def send_counted(connection,payload):
    """Count actual bytes accepted by socket.send; broken connections raise, never report success."""
    view=memoryview(payload);sent=0
    while sent<len(view):
        count=connection.send(view[sent:])
        if count==0:raise ConnectionError('Socket closed during transmission')
        sent+=count
    return sent


def crypto_dependencies():
    """Load only the controlled snapshot's crypto/protocol modules, never an experimental runner."""
    from carat.crypto.paillier_backend import PaillierBackend
    from carat.crypto.ciphertext_bound_range_proof import CiphertextBoundRangeProofPrototype
    from carat.crypto.signatures import generate_keypair,verify
    from carat.protocol.protected_reports import create_signed_encrypted_report,ProtectedReportAdmission,SignedEncryptedReport
    from carat.protocol.receipts import create_aggregate_receipt_signature,create_audit_receipt_signature
    from carat.io.canonical import canonical_serialize
    return SimpleNamespace(**locals())


def receive_exact(connection,length):
    """Read a bounded frame segment; EOF or socket deadline raises and cannot become a success row."""
    if not 0<=length<=8*1024*1024:raise ValueError('Frame size exceeds qualification bound')
    payload=bytearray()
    while len(payload)<length:
        block=connection.recv(min(65536,length-len(payload)))
        if not block:raise ConnectionError('Truncated development frame')
        payload.extend(block)
    return bytes(payload)


def send_frame(connection,message,wire,label):
    """Send strict JSON plus length prefix, counting actual send return values separately from payload."""
    payload=json.dumps(message,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
    if len(payload)>8*1024*1024:raise ValueError('Oversized development payload')
    sent=send_counted(connection,len(payload).to_bytes(4,'big')+payload)
    wire.append({'direction':'send','message':label,'payload_bytes':len(payload),'framing_bytes':4,'actual_send_bytes':sent})


def receive_frame(connection,wire,label):
    """Decode one bounded JSON frame and retain receive byte count for cross-process conservation."""
    length=int.from_bytes(receive_exact(connection,4),'big');payload=receive_exact(connection,length)
    wire.append({'direction':'receive','message':label,'payload_bytes':length,'framing_bytes':4,'actual_receive_bytes':length+4})
    return json.loads(payload)


def preflight_loopback():
    """Bound the Windows connect check before socketpair's emulated blocking accept."""
    if sys.platform != "win32":
        return
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(3)
        try:
            with socket.create_connection(server.getsockname(), timeout=3):
                peer, _ = server.accept()
                peer.close()
        except OSError as error:
            raise RuntimeError(f"D.6 Socket loopback preflight failed: {error}") from error
