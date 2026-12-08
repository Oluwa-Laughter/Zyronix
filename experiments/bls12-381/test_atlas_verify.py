import copy
import os
import unittest
from verify import verify, load, curve_order
RELATION="atlas16-bls12-381-threshold-v1"
class AtlasTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v=load(os.environ["ZYRONIX_ATLAS_VECTOR"])
    def test_real(self):
        self.assertTrue(verify(self.v,RELATION))
        self.assertNotIn("score",self.v["evaluation"])
    def test_wrong_relation(self):
        with self.assertRaises(ValueError): verify(self.v)
        v=copy.deepcopy(self.v);v["relation"]="bls-reference-exact-v1"
        with self.assertRaises(ValueError): verify(v,RELATION)
    def test_public_inputs(self):
        for k in ("model_commitment","benchmark_commitment","context","evidence"):
            v=copy.deepcopy(self.v);v["evaluation"][k]=f'{(int(v["evaluation"][k],16)+1)%curve_order:064x}'
            self.assertFalse(verify(v,RELATION))
        v=copy.deepcopy(self.v);v["evaluation"]["minimum_correct"]=13
        self.assertFalse(verify(v,RELATION))
    def test_bad_key(self):
        v=copy.deepcopy(self.v);v["key"]["alpha"]=v["evaluation"]["proof"]["a"]
        self.assertFalse(verify(v,RELATION))
if __name__=="__main__": unittest.main()
