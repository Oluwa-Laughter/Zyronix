import copy
import os
import unittest
from pathlib import Path
from verify import verify,load,curve_order
class MetricsTests(unittest.TestCase):
    def test_vectors_and_hidden_counts(self):
        for name in ("precision","recall","f1"):
            v=load(Path(os.environ["ZYRONIX_METRIC_VECTORS"])/(name+".json"))
            relation=f"veil16-bls12-381-{name}-v1"
            self.assertTrue(verify(v,relation))
            self.assertEqual(set(v["evaluation"]),{"model_commitment","benchmark_commitment","context","minimum_bps","evidence","proof"})
            with self.assertRaises(ValueError): verify(v,"atlas16-bls12-381-threshold-v1")
            for k in ("model_commitment","benchmark_commitment","context","evidence"):
                bad=copy.deepcopy(v);bad["evaluation"][k]=f'{(int(bad["evaluation"][k],16)+1)%curve_order:064x}'
                self.assertFalse(verify(bad,relation))
            bad=copy.deepcopy(v);bad["evaluation"]["minimum_bps"]+=1
            self.assertFalse(verify(bad,relation))
            bad=copy.deepcopy(v);bad["evaluation"]["minimum_bps"]=0
            with self.assertRaises(ValueError): verify(bad,relation)
if __name__=="__main__":unittest.main()
