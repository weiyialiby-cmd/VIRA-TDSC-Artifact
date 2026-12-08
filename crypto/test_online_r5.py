"""Defensive regression checks on locally generated synthetic R5 statements."""
from copy import deepcopy
import sys
import unittest
from unittest.mock import patch

class ReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        """Load the frozen report fixture only for this class and make a fresh public key."""
        modules=patch.dict(sys.modules)
        modules.start()
        cls.addClassCleanup(modules.stop)
        for name in list(sys.modules):
            if name=="carat" or name.startswith("carat.") or name == "r5_online":
                del sys.modules[name]
        from carat.crypto.paillier_backend import PaillierBackend
        from carat.crypto.ciphertext_bound_range_proof import RangeProofWitness
        import r5_online
        cls.suite=r5_online
        cls.witness_type=RangeProofWitness
        cls.backend=PaillierBackend(PaillierBackend.generate_keypair(bits=2048).public_key)
        cls.provider=r5_online.OnlineRangeProof(cls.backend)
        cls.ctx=dict(run_id="test",task_id="trial",round_id=1,pid_or_report_digest="fixture",
                     q_y=100,interval_version="0-100")
    def sample(self,m):
        """Create a valid local statement and keep the witness inside the test."""
        n=self.backend.public_key.n
        r=self.provider._random_coprime(n)
        c=self.backend.serialize(self.backend.encrypt_integer(m,randomness=r))
        opening=self.provider.create_commitment(m)
        return c,opening.commitment,self.witness_type(m,r,opening.randomness)
    def test_rfc_and_integer_bounds(self):
        """Match RFC 9380 J.1.1's empty-message output and the measured interval's exact bounds."""
        ec=self.suite.ec
        self.assertEqual(ec.hash_to_curve(b"",b"QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_RO_").hex(),
                         "032c15230b26dbc6fc9a37051158c95b79656e17a1a920b11394ca91c44247d3e4")
        self.assertEqual(self.suite.MASK,2**94)
        self.assertLess(2*self.suite.RESPONSE+10000*(self.suite.LIMIT-1),ec.ORDER)
        self.assertEqual(ec.add(ec.H,ec.neg(ec.H)),ec.INFINITY)
    def test_honest_and_out_of_range(self):
        """Check both accepted endpoints and both excluded neighboring integers."""
        for m in (-1,0,10000,10001):
            with self.subTest(m=m):
                c,C,w=self.sample(m)
                if 0<=m<=10000:
                    proof=self.provider.prove_range(c,C,(0,10000),self.ctx,w)
                    self.assertTrue(self.provider.verify_range(c,C,(0,10000),proof,self.ctx))
                else:
                    with self.assertRaises(ValueError):
                        self.provider.prove_range(c,C,(0,10000),self.ctx,w)
    def test_context_ciphertext_and_proof_changes(self):
        """Reject every modified context, ciphertext, prefix challenge, bit scalar or vector order."""
        p=self.provider
        c,C,w=self.sample(127)
        proof=p.prove_range(c,C,(0,10000),self.ctx,w)
        self.assertFalse(p.verify_range(c,C,(0,10000),b"["*2000+b"]"*2000,self.ctx))
        for field,v in self.ctx.items():
            changed=dict(self.ctx,**{field:v+1 if type(v) is int else v+"x"})
            self.assertFalse(p.verify_range(c,C,(0,10000),proof,changed))
        for m in (-1,127,10001):
            self.assertFalse(p.verify_range(self.sample(m)[0],C,(0,10000),proof,self.ctx))
        base=p._parse_proof(proof)
        for field,i in (("equality",2),("equality",3),("membership",1)):
            body=deepcopy(base)
            row=body[field][0] if field=="equality" else body[field]["lower"][0]
            row[i]=p._signed_hex(int(row[i],16)+1)
            self.assertFalse(p.verify_range(c,C,(0,10000),p._canonical_json(body),self.ctx))
        base["equality"].reverse()
        self.assertFalse(p.verify_range(c,C,(0,10000),p._canonical_json(base),self.ctx))
if __name__=="__main__":
    unittest.main()
