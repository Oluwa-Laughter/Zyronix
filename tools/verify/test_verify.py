import copy
import json
import os
import unittest
from pathlib import Path

from py_ecc.optimized_bn128 import G1,G2,normalize,field_modulus,curve_order
from verify import g1,g2,scalar,verify,read_json

ROOT=Path(__file__).parent
def hex32(x): return f"{int(x):064x}"

def encode_g1(p):
    x,y=normalize(p)
    return hex32(x)+hex32(y)

def encode_g2(p):
    x,y=normalize(p)
    return "".join(hex32(v) for v in (x.coeffs[1],x.coeffs[0],y.coeffs[1],y.coeffs[0]))


class EncodingTests(unittest.TestCase):
    def test_g1_and_g2_generators(self):
        self.assertEqual(normalize(g1(encode_g1(G1))),normalize(G1))
        self.assertEqual(normalize(g2(encode_g2(G2))),normalize(G2))

    def test_field_and_width(self):
        self.assertEqual(scalar(hex32(curve_order-1)),curve_order-1)
        for x in (hex32(curve_order),"00","zz"*32):
            with self.assertRaises(ValueError): scalar(x)
        with self.assertRaises(ValueError): g1(hex32(field_modulus)+hex32(2))

    def test_identity_and_malformed(self):
        with self.assertRaises(ValueError): g1("00"*64)
        with self.assertRaises(ValueError): g2("00"*128)
        with self.assertRaises(ValueError): g1(hex32(1)+hex32(3))

    def test_non_subgroup_point(self):
        # Deterministically generated on the twist with x=(2,1);
        # multiply by the scalar modulus is not the identity.
        point = ("0000000000000000000000000000000000000000000000000000000000000001"
                 "0000000000000000000000000000000000000000000000000000000000000002"
                 "2b76c179599bb92a963dac85546a005a777f7c13f6a7b75d5918b6b5808f5fde"
                 "101f7278419308b95099eca02dcee0c5381f4d26d1d62313f057167f064101ce")
        with self.assertRaisesRegex(ValueError, "subgroup"):
            g2(point)

    def test_wrong_limb_order(self):
        x,y=normalize(G2)
        wrong="".join(hex32(v) for v in (*x.coeffs,*y.coeffs))
        with self.assertRaises(ValueError): g2(wrong)


class ProofTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        base=Path(os.environ.get("ZYRONIX_VECTOR_DIR",ROOT/"fixtures"))
        cls.key=read_json(base/"vk.json")
        cls.e=read_json(base/"evaluation.json")

    def test_real_proof(self):
        self.assertTrue(verify(self.key,self.e))

    def test_wrong_score_and_context(self):
        e=copy.deepcopy(self.e)
        e["score"]=(e["score"]+1)%5
        self.assertFalse(verify(self.key,e))
        e=copy.deepcopy(self.e)
        e["context"]=hex32((int(e["context"],16)+1)%curve_order)
        self.assertFalse(verify(self.key,e))

    def test_swapped_commitments(self):
        e=copy.deepcopy(self.e)
        e["model_commitment"],e["benchmark_commitment"]=e["benchmark_commitment"],e["model_commitment"]
        self.assertFalse(verify(self.key,e))

    def test_wrong_proof_encoding(self):
        e=copy.deepcopy(self.e)
        e["proof"]["b"]="00"*128
        with self.assertRaises(ValueError): verify(self.key,e)

    def test_wrong_key_shape(self):
        k=copy.deepcopy(self.key)
        k["ic"]=k["ic"][:-1]
        with self.assertRaises(ValueError): verify(k,self.e)


class AtlasTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        base=ROOT/"fixtures"/"atlas16"
        cls.key=read_json(base/"vk.json")
        cls.e=read_json(base/"evaluation.json")

    def test_actual_atlas_proof(self):
        self.assertTrue(verify(self.key,self.e,"atlas16-threshold"))
        self.assertNotIn("score",self.e)

    def test_altered_threshold(self):
        e=dict(self.e,minimum_correct=13)
        self.assertFalse(verify(self.key,e,"atlas16-threshold"))
        e=dict(self.e,minimum_correct=0)
        with self.assertRaises(ValueError): verify(self.key,e,"atlas16-threshold")

    def test_explicit_relation_and_key(self):
        with self.assertRaises(ValueError): verify(self.key,self.e)
        v1_key=read_json(ROOT/"fixtures"/"vk.json")
        self.assertFalse(verify(v1_key,self.e,"atlas16-threshold"))
        e=read_json(ROOT/"fixtures"/"evaluation.json")
        with self.assertRaises(ValueError): verify(self.key,e,"atlas16-threshold")


if __name__=="__main__": unittest.main()
