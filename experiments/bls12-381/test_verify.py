import copy
import os
import unittest
from pathlib import Path
from verify import verify,load,g1,g2,curve_order,field_modulus

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v=load(Path(os.environ.get("ZYRONIX_BLS_VECTOR", Path(__file__).parent/"fixtures/vector.json")))
    def test_valid(self):
        self.assertTrue(verify(self.v))
    def test_changed_score(self):
        v=copy.deepcopy(self.v);v["evaluation"]["score"]=3
        self.assertFalse(verify(v))
    def test_context(self):
        v=copy.deepcopy(self.v);v["evaluation"]["context"]=f"{2:064x}"
        self.assertFalse(verify(v))
    def test_wrong_key(self):
        v=copy.deepcopy(self.v);v["key"]["alpha"]=v["evaluation"]["proof"]["a"]
        self.assertFalse(verify(v))
    def test_curve(self):
        v=copy.deepcopy(self.v);v["curve"]="bn254"
        with self.assertRaises(ValueError): verify(v)
    def test_noncanonical(self):
        v=copy.deepcopy(self.v);v["evaluation"]["context"]=f"{curve_order:064x}"
        with self.assertRaises(ValueError): verify(v)
        with self.assertRaises(ValueError): g1(f"{field_modulus:096x}"+"00"*48)
    def test_identity_and_subgroup(self):
        with self.assertRaises(ValueError): g1("40"+"00"*95)
        with self.assertRaises(ValueError): g2("00"*192)
        with self.assertRaises(ValueError): g1("00"*95+"02")
if __name__=="__main__": unittest.main()
