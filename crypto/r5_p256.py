"""P-256 group operations and Paillier exponentiation for the VIRA research prototype.

OpenSSL owns all native calculations. Public generators use RFC 9380 section 8.2.
Each operation has its own native temporaries, including when called from verifier threads.
"""
import ctypes as ct
import ctypes.util
import hashlib
import os
from contextlib import ExitStack
from pathlib import Path
import sys

FIELD = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
CURVE_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
INFINITY = b"\x00"

def _library():
    """Locate OpenSSL from an explicit configuration, Python or the operating system."""
    configured = os.environ.get("VIRA_OPENSSL_LIB")
    if configured:
        return ct.CDLL(configured)
    for folder in (Path(sys.base_prefix) / "DLLs", Path(sys.base_prefix)):
        for name in ("libcrypto-3.dll", "libcrypto-3-x64.dll"):
            if (folder / name).is_file():
                return ct.CDLL(str(folder / name))
    name = ct.util.find_library("crypto")
    if not name:
        raise ImportError("OpenSSL libcrypto with P-256 support is required")
    return ct.CDLL(name)

_lib = _library()
P, I, S, C = ct.c_void_p, ct.c_int, ct.c_size_t, ct.c_char_p

def _bind(name, result, *arguments):
    """Declare one OpenSSL ABI signature before invoking it."""
    function = getattr(_lib, name)
    function.restype, function.argtypes = result, arguments
    return function

_bn = _bind("BN_bin2bn", P, C, I, P)
_free_bn = _bind("BN_clear_free", None, P)
_bn_new = _bind("BN_new", P)
_export = _bind("BN_bn2binpad", I, P, P, I)
_exp = _bind("BN_mod_exp_mont_consttime", I, P, P, P, P, P, P)
_ctx = _bind("BN_CTX_new", P)
_free_ctx = _bind("BN_CTX_free", None, P)
_group = _bind("EC_GROUP_new_by_curve_name", P, I)(_bind("OBJ_txt2nid", I, C)(b"prime256v1"))
if not _group:
    raise ImportError("OpenSSL has no P-256 group")
_point = _bind("EC_POINT_new", P, P)
_free_pt = _bind("EC_POINT_clear_free", None, P)
_read = _bind("EC_POINT_oct2point", I, P, P, C, S, P)
_encode = _bind("EC_POINT_point2oct", S, P, P, I, P, S, P)
_add = _bind("EC_POINT_add", I, P, P, P, P, P)
_mul = _bind("EC_POINT_mul", I, P, P, P, P, P, P)

def _own(stack, pointer, release):
    """Attach an allocated OpenSSL object to a single lexical lifetime."""
    if not pointer:
        raise MemoryError("OpenSSL allocation failed")
    stack.callback(release, pointer)
    return pointer

def _number(stack, integer):
    """Import a nonnegative Python integer and clear the native copy on return."""
    raw = integer.to_bytes(max(1, (integer.bit_length()+7)//8), "big")
    return _own(stack, _bn(raw, len(raw), None), _free_bn)

def _point_arg(stack, raw, ctx):
    """Decode only canonical compressed points and the canonical identity."""
    if raw != INFINITY and (len(raw) != 33 or raw[0] not in (2, 3)
                            or int.from_bytes(raw[1:], "big") >= FIELD):
        raise ValueError("invalid compressed P-256 point")
    point = _own(stack, _point(_group), _free_pt)
    if _read(_group, point, raw, len(raw), ctx) != 1:
        raise ValueError("point is outside P-256")
    return point

def _encoded(point, ctx):
    """Encode a native point in its unique compressed SEC1 representation."""
    buf = ct.create_string_buffer(33)
    size = _encode(_group, point, 2, buf, 33, ctx)
    if size not in (1, 33):
        raise ValueError("P-256 encoding failed")
    return buf.raw[:size]

def validate(raw):
    """Check a canonical on-curve encoding, including the identity for commitments."""
    with ExitStack() as stack:
        ctx = _own(stack, _ctx(), _free_ctx)
        _point_arg(stack, raw, ctx)
    return raw

def add(first, second):
    """Add two encoded group elements and return their compressed sum."""
    with ExitStack() as stack:
        ctx = _own(stack, _ctx(), _free_ctx)
        left, right = _point_arg(stack, first, ctx), _point_arg(stack, second, ctx)
        if _add(_group, left, left, right, ctx) != 1:
            raise ValueError("P-256 addition failed")
        return _encoded(left, ctx)

def mul(point, scalar):
    """Multiply a canonical point by a scalar reduced modulo the group order."""
    with ExitStack() as stack:
        ctx = _own(stack, _ctx(), _free_ctx)
        native = _point_arg(stack, point, ctx)
        k = _number(stack, scalar % ORDER)
        if _mul(_group, native, None, native, k, ctx) != 1:
            raise ValueError("P-256 multiplication failed")
        return _encoded(native, ctx)

def neg(point):
    """Negate a previously validated compressed point."""
    return point if point == INFINITY else bytes([point[0]^1])+point[1:]

def pow_mod(base, exponent, modulus):
    """Run OpenSSL Montgomery exponentiation for an odd modulus without sharing native state."""
    with ExitStack() as stack:
        ctx = _own(stack, _ctx(), _free_ctx)
        out = _own(stack, _bn_new(), _free_bn)
        if _exp(out, _number(stack,base), _number(stack,exponent), _number(stack,modulus), ctx, None) != 1:
            raise ArithmeticError("OpenSSL exponentiation failed")
        width = (modulus.bit_length()+7)//8
        raw = ct.create_string_buffer(width)
        if _export(out,raw,width) != width:
            raise ArithmeticError("OpenSSL integer serialization failed")
        return int.from_bytes(raw.raw, "big")

def hash_to_curve(message, dst):
    """Hash public generator labels with P256_XMD:SHA-256_SSWU_RO_ (short DST)."""
    if not 0 < len(dst) <= 255:
        raise ValueError("expected a short nonempty RFC 9380 DST")
    dst = dst + bytes([len(dst)])
    def sha(data):
        """Return one SHA-256 block."""
        return hashlib.sha256(data).digest()
    b0 = sha(bytes(64)+message+b"\x00\x60\x00"+dst)
    blocks = [sha(b0+b"\x01"+dst)]
    for counter in (2,3):
        blocks.append(sha(bytes(a^b for a,b in zip(b0,blocks[-1]))+bytes([counter])+dst))
    uniform = b"".join(blocks)
    points = []
    for start in (0,48):
        u = int.from_bytes(uniform[start:start+48],"big") % FIELD
        zu2 = -10*u*u % FIELD
        denominator = (zu2*zu2+zu2) % FIELD
        x = (CURVE_B*pow(30,-1,FIELD) if not denominator else
             CURVE_B*pow(3,-1,FIELD)*(1+pow(denominator,-1,FIELD))) % FIELD
        for candidate in (x, zu2*x % FIELD):
            rhs = (candidate**3-3*candidate+CURVE_B) % FIELD
            y = pow(rhs,(FIELD+1)//4,FIELD)
            if y*y % FIELD == rhs:
                points.append(bytes([2+(u&1)])+candidate.to_bytes(32,"big"))
                break
        else:
            raise ArithmeticError("SSWU mapping failed")
    return add(*points)

PEDERSEN_DST = b"VIRA-R5-PEDERSEN-P256_XMD:SHA-256_SSWU_RO_-V1"
G = hash_to_curve(b"VIRA R5 Pedersen G", PEDERSEN_DST)
H = hash_to_curve(b"VIRA R5 Pedersen H", PEDERSEN_DST)
if G == INFINITY or H in (INFINITY,G,neg(G)):
    raise RuntimeError("degenerate public generators")
