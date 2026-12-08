"""Versioned VIRA R5 suite for [0,10000]. SHA-256 has separate bit and equality domains.

The public report API exposes no oracle history. In-memory instrumentation is restricted
to the explicit sampled-transcript test interface. All group/scalar encodings are canonical.
"""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import math
import secrets
from carat.crypto.ciphertext_bound_range_proof import (
    CiphertextBoundRangeProofPrototype as LegacyRangeProof, CommitmentOpening, RangeProofWitness)
from carat.io.canonical import canonical_serialize
import r5_p256 as ec

SUITE = "VIRA-R5-P256-FISCHLIN-S0-r16-b8-t16-s64-v1"
R, BITS, TRIAL_BITS, SLACK = 16, 8, 16, 64
M = 10000
LIMIT = 1 << TRIAL_BITS
MASK = 1 << (M.bit_length()+TRIAL_BITS+SLACK)
RESPONSE = MASK + M*(LIMIT-1)
if 2*RESPONSE + M*(LIMIT-1) >= ec.ORDER:
    raise RuntimeError("integer consistency prerequisite failed")

def _join(*parts):
    """Encode a tuple of byte strings with unambiguous boundaries."""
    return b"".join(len(p).to_bytes(4,"big")+p for p in parts)

def _uint(value):
    """Encode a nonnegative integer minimally as an unsigned big-endian string."""
    return value.to_bytes(max(1,(value.bit_length()+7)//8),"big")

def _point(text):
    """Reject alternate hexadecimal or curve encodings before doing arithmetic."""
    if not isinstance(text,str) or len(text) not in (2,66):
        raise ValueError("invalid point length")
    raw = bytes.fromhex(text)
    if raw.hex() != text:
        raise ValueError("noncanonical point")
    return ec.validate(raw)

def _commit(m, s):
    """Compute the additive Pedersen commitment to a signed message and scalar opening."""
    return ec.add(ec.mul(ec.G,m),ec.mul(ec.H,s))

def _bit_hash(digest, side, i, point, first, second):
    """Bind both branches, offset side, index and report to one full-width OR challenge."""
    data = _join(b"VIRA-R5-BIT-P256-v1",digest,side.encode(),bytes([i]),point,first,second)
    return int.from_bytes(hashlib.sha256(data).digest(),"big") % ec.ORDER

def _vector_prefix(digest, announcements):
    """Hash the entire ordered vector once before scanning any repetition."""
    return hashlib.sha256(_join(b"VIRA-R5-FISCHLIN-v1",digest,
        *(_join(_uint(an),ac) for an,ac in announcements)))

def _trial(prefix, i, e, zm, zr, zs, modulus_bytes):
    """Encode a signed response, hashing the high byte for the S=0 acceptance rule."""
    state = prefix.copy()
    state.update(bytes([i])+e.to_bytes(2,"big")+zm.to_bytes(13,"big",signed=True)
                 +zr.to_bytes(modulus_bytes,"big")+zs.to_bytes(32,"big"))
    return state.digest()[0]

class OnlineRangeProof(LegacyRangeProof):
    """A distinct wire suite for the native VIRA report and admission APIs."""
    def __init__(self,paillier_backend):
        """Use only the public key for verification and require the measured Paillier profile."""
        self.backend = paillier_backend
        key = self.backend.public_key
        if key.g != key.n+1 or key.n.bit_length()<2047 or 2*RESPONSE >= key.n:
            raise ValueError("requires a trusted 2048-bit or larger g=N+1 Paillier setup")
        self.nbytes=(key.n.bit_length()+7)//8

    def create_commitment(self, canonical_integer, randomness=None):
        """Return the suite-tagged point and its secret scalar to the worker."""
        self._require_int(canonical_integer,"message")
        s = secrets.randbelow(ec.ORDER) if randomness is None else randomness
        self._require_int(s,"blinding")
        if not 0<=s<ec.ORDER:
            raise ValueError("opening outside scalar field")
        return CommitmentOpening(b"VIRA-EC1\0"+_commit(canonical_integer,s),s)

    def _validate_public(self,ciphertext,commitment,interval,context):
        """Check the fixed measured range, typed context, canonical ciphertext and point."""
        if interval!=(0,M) or not isinstance(commitment,bytes) or not commitment.startswith(b"VIRA-EC1\0"):
            raise ValueError("unexpected profile or commitment suite")
        c=self.backend.deserialize(ciphertext)
        n=self.backend.public_key.n
        if not 0<c.value<n*n or math.gcd(c.value,n)!=1 or self.backend.serialize(c)!=ciphertext:
            raise ValueError("invalid ciphertext")
        return dict(ciphertext=c,ciphertext_bytes=ciphertext,commitment=ec.validate(commitment[9:]),
                    commitment_bytes=commitment,lower=0,upper=M,context=self._normalize_context(context))

    def _validate_witness(self,public,witness):
        """Check that the same in-range integer opens both objects before generating a report."""
        if not isinstance(witness,RangeProofWitness):
            raise TypeError("expected a range proof witness")
        m,r,s = witness.canonical_integer,witness.paillier_randomness,witness.commitment_randomness
        n=self.backend.public_key.n
        if not all(type(v) is int for v in (m,r,s)) or not (0<=m<=M and 0<r<n and math.gcd(r,n)==1 and 0<=s<ec.ORDER):
            raise ValueError("invalid witness")
        if _commit(m,s)!=public["commitment"] or (1+m*n)*ec.pow_mod(r,n,n*n)%(n*n)!=public["ciphertext"].value:
            raise ValueError("inconsistent witness")

    def _statement_serialization(self,public):
        """Bind the suite, ciphertext, commitment, interval, public key and all six context fields."""
        ctx=public["context"]
        return canonical_serialize(SUITE,(("n",self.backend.public_key.n),("g",self.backend.public_key.g),
            ("ciphertext",public["ciphertext_bytes"]),("commitment",public["commitment_bytes"]),
            ("lower",0),("upper",M),*((k,ctx[k]) for k in sorted(ctx))))

    def _prove_membership(self,public,witness,digest):
        """Generate two 14-bit decompositions whose weighted blindings open the prescribed points."""
        sides={}
        for side,value,opening in (("lower",witness.canonical_integer,witness.commitment_randomness),
                                   ("upper",M-witness.canonical_integer,-witness.commitment_randomness)):
            blind=[secrets.randbelow(ec.ORDER) for _ in range(13)]
            residual=opening-sum(v<<j for j,v in enumerate(blind))
            blind.append(residual*pow(1<<13,-1,ec.ORDER)%ec.ORDER)
            entries=[]
            for i,s in enumerate(blind):
                bit=(value>>i)&1
                point=_commit(bit,s)
                statements=(point,ec.add(point,ec.neg(ec.G)))
                fake=1-bit
                e=[0,0]; z=[0,0]; a=[None,None]
                e[fake],z[fake],nonce=(secrets.randbelow(ec.ORDER) for _ in range(3))
                a[fake]=ec.add(ec.mul(ec.H,z[fake]),ec.mul(statements[fake],-e[fake]))
                a[bit]=ec.mul(ec.H,nonce)
                e[bit]=(_bit_hash(digest,side,i,point,*a)-e[fake])%ec.ORDER
                z[bit]=(nonce+e[bit]*s)%ec.ORDER
                entries.append([point.hex(),*(self._hex(v) for v in (*e,*z))])
            sides[side]=entries
        return sides

    def _verify_membership(self,public,proof,digest):
        """Recompute both OR announcements and both 14-term commitment sums."""
        if type(proof) is not dict or set(proof)!={"lower","upper"}:
            return False
        targets=(public["commitment"],ec.add(ec.mul(ec.G,M),ec.neg(public["commitment"])))
        for side,target in zip(("lower","upper"),targets):
            entries=proof[side]
            if type(entries) is not list or len(entries)!=14:
                return False
            points=[]
            for i,row in enumerate(entries):
                if type(row) is not list or len(row)!=5:
                    return False
                point=_point(row[0])
                e0,e1,z0,z1=(self._parse_hex(x) for x in row[1:])
                if max(e0,e1,z0,z1)>=ec.ORDER:
                    return False
                a0=ec.add(ec.mul(ec.H,z0),ec.mul(point,-e0))
                a1=ec.add(ec.mul(ec.H,z1),ec.mul(ec.add(point,ec.neg(ec.G)),-e1))
                if (e0+e1)%ec.ORDER!=_bit_hash(digest,side,i,point,a0,a1):
                    return False
                points.append(point)
            total=ec.INFINITY
            for point in reversed(points):
                total=ec.add(ec.add(total,total),point)
            if total!=target:
                return False
        return True

    def _prove_equality(self,public,witness,digest,observe=None):
        """Search canonical challenges with incremental responses; discard exhausted vectors."""
        n=self.backend.public_key.n
        m,r,s=witness.canonical_integer,witness.paillier_randomness,witness.commitment_randomness
        for _ in range(2):
            seeds=[]; announcements=[]
            for i in range(R):
                a=secrets.randbelow(2*MASK+1)-MASK
                u=self._random_coprime(n); v=secrets.randbelow(ec.ORDER)
                seeds.append((a,u,v))
                announcements.append(((1+a*n)*ec.pow_mod(u,n,n*n)%(n*n),_commit(a,v)))
            prefix=_vector_prefix(digest,announcements)
            rows=[]
            for i,(zm,zr,zs) in enumerate(seeds):
                for e in range(LIMIT):
                    h=_trial(prefix,i,e,zm,zr,zs,self.nbytes)
                    if observe is not None:
                        observe(digest,tuple(announcements),i,e,zm,zr,zs)
                    if h==0:
                        an,ac=announcements[i]
                        rows.append([self._hex(an),ac.hex(),self._hex(e),self._signed_hex(zm),self._hex(zr),self._hex(zs)])
                        break
                    zm+=m
                    zr=zr*r%n
                    zs=(zs+s)%ec.ORDER
                else:
                    break
            if len(rows)==R:
                return rows
        raise RuntimeError("Fischlin challenge search exhausted two fresh vectors")

    def equations(self,c,announcement,e,zm,zr,zs):
        """Check a single canonical algebraic response, independently of its hash score."""
        n=self.backend.public_key.n; an,ac=announcement
        if not (0<an<n*n and math.gcd(an,n)==1 and 0<=e<LIMIT and abs(zm)<=RESPONSE and
                0<zr<n and math.gcd(zr,n)==1 and 0<=zs<ec.ORDER):
            return False
        cipher,commitment=c
        return ((1+zm*n)*ec.pow_mod(zr,n,n*n)%(n*n)==an*pow(cipher,e,n*n)%(n*n)
                and _commit(zm,zs)==ec.add(ac,ec.mul(commitment,e)))

    def _verify_equality(self,public,proof,digest):
        """Check all prefixes before verifying each Paillier and P-256 equation in four threads."""
        if type(proof) is not list or len(proof)!=R:
            return False
        announcements=[]; responses=[]
        for row in proof:
            if type(row) is not list or len(row)!=6:
                return False
            announcements.append((self._parse_hex(row[0]),_point(row[1])))
            responses.append((self._parse_hex(row[2]),self._parse_signed_hex(row[3]),
                              self._parse_hex(row[4]),self._parse_hex(row[5])))
        prefix=_vector_prefix(digest,announcements)
        for i,(e,zm,zr,zs) in enumerate(responses):
            if not 0<=e<LIMIT or abs(zm)>RESPONSE or not 0<zr<self.backend.public_key.n or zs>=ec.ORDER:
                return False
            if _trial(prefix,i,e,zm,zr,zs,self.nbytes)!=0:
                return False
        statement=(public["ciphertext"].value,public["commitment"])
        with ThreadPoolExecutor(max_workers=4) as pool:
            futures=[pool.submit(self.equations,statement,a,*v) for a,v in zip(announcements,responses)]
            return all(f.result() for f in futures)

    def assemble_proof(self,ciphertext,commitment,interval,context,membership,equality):
        """Assemble this version's canonical public transport proof."""
        public=self._validate_public(ciphertext,commitment,interval,context)
        return self._canonical_json(dict(protocol=SUITE,statement_digest=self._statement_digest(public).hex(),
                                         membership=membership,equality=equality))

    def prove_range(self,ciphertext,commitment,interval,context,witness):
        """Generate fresh bit and equality components on the same statement digest."""
        public=self._validate_public(ciphertext,commitment,interval,context)
        self._validate_witness(public,witness)
        digest=self._statement_digest(public)
        return self.assemble_proof(ciphertext,commitment,interval,context,
                                   self._prove_membership(public,witness,digest),self._prove_equality(public,witness,digest))

    @staticmethod
    def _parse_proof(proof):
        """Bound the wire input and reject alternate serialization and suite downgrade."""
        if type(proof) is not bytes or len(proof)>128*1024:
            raise ValueError("invalid proof size")
        try:
            parsed=json.loads(proof)
            canonical=LegacyRangeProof._canonical_json(parsed)
        except RecursionError as error:
            raise ValueError("proof nesting exceeds the wire schema") from error
        if type(parsed) is not dict or set(parsed)!={"protocol","statement_digest","membership","equality"} or parsed["protocol"]!=SUITE:
            raise ValueError("invalid proof suite")
        if canonical!=proof:
            raise ValueError("noncanonical wire proof")
        return parsed
