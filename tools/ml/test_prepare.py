import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from prepare import FR, fit, metrics, model, prepare, read_rows, predict


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.rows = [{"features":[0,0],"label":False},
                     {"features":[1,1],"label":False},
                     {"features":[3,1],"label":True},
                     {"features":[0,4],"label":True}]
        self.model = {"weights":[2,3],"bias":1,"threshold":10}

    def tearDown(self):
        self.tmp.cleanup()

    def test_reference_predictions(self):
        self.assertEqual(metrics(self.model,self.rows)["score"],4)
        self.assertEqual(metrics(self.model,self.rows)["f1"],{"numerator":4,"denominator":4})
        self.assertFalse(metrics(self.model,self.rows)["cryptographically_verified"])

    def test_unsigned_boundaries(self):
        self.assertTrue(predict({"weights":[255,255],"bias":255,"threshold":255},
                                {"features":[255,255],"label":True}))
        self.assertTrue(predict({"weights":[0,0],"bias":0,"threshold":0}, self.rows[0]))

    def test_train_is_deterministic(self):
        fitted = fit(self.rows)
        self.assertEqual(fitted,fit(list(reversed(self.rows))))
        self.assertEqual(metrics(fitted,self.rows)["score"],4)
        self.assertEqual(fitted,model(fitted))

    def test_threshold_search_matches_brute_force(self):
        from prepare import GRID
        rows = self.rows + [{"features":[255,255],"label":False}]
        expected = min((-metrics({"weights":[a,b],"bias":0,"threshold":t},rows)["score"], a+b,a,b,t)
                       for a in GRID for b in GRID for t in range(256))
        m = fit(rows)
        self.assertEqual((-metrics(m,rows)["score"],sum(m["weights"]),*m["weights"],m["threshold"]),expected)

    def test_undefined_metrics_are_not_zero(self):
        report = metrics({"weights":[0,0],"bias":0,"threshold":1},[self.rows[0]])
        self.assertIsNone(report["precision"])
        self.assertIsNone(report["recall"])

    def test_validation(self):
        for v in (-1,256,True,1.5,"2"):
            with self.assertRaises(ValueError):
                model(dict(self.model,bias=v))
        with self.assertRaises(ValueError):
            model(dict(self.model,extra=1))

    def test_csv_strict(self):
        path=self.root/"data.csv"
        path.write_text("x0,x1,label\n1,2,1\n")
        self.assertEqual(read_rows(path,4),[{"features":[1,2],"label":True}])
        for text in ("x0,x1,label\n1,2,2\n","x0,x1,label\n256,2,1\n","x0,x1,label\n1.2,2,1\n","wrong\n1,2,1\n"):
            path.write_text(text)
            with self.assertRaises(ValueError): read_rows(path,4)

    def test_csv_bound(self):
        path=self.root/"data.csv"
        path.write_text("x0,x1,label\n"+"1,2,1\n"*5)
        with self.assertRaises(ValueError): read_rows(path,4)

    def test_private_witness(self):
        path=self.root/"witness.secret"
        prepare(self.model,self.rows,path)
        data=json.loads(path.read_text())
        self.assertEqual(data["weights"],[2,3])
        self.assertEqual(data["rows"],self.rows)
        for k in ("model_salt","benchmark_salt"):
            self.assertEqual(len(data[k]),64)
            self.assertTrue(0<int(data[k],16)<FR)
        self.assertNotEqual(data["model_salt"],data["benchmark_salt"])
        if os.name=="posix": self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600)
        with self.assertRaises(FileExistsError): prepare(self.model,self.rows,path)
        with self.assertRaises(ValueError): prepare(self.model,self.rows[:3],self.root/"invalid")

    def test_atlas_witness_size(self):
        path=self.root/"atlas.secret"
        prepare(self.model,self.rows*4,path,16)
        self.assertEqual(len(json.loads(path.read_text())["rows"]),16)
        with self.assertRaises(ValueError):
            prepare(self.model,self.rows*4,self.root/"v1.secret")
        with self.assertRaises(ValueError):
            prepare(self.model,self.rows,self.root/"atlas-invalid.secret",16)

    def test_symlink_not_overwritten(self):
        original=self.root/"original"
        original.write_text("unchanged")
        link=self.root/"link"
        link.symlink_to(original)
        with self.assertRaises(FileExistsError): prepare(self.model,self.rows,link)
        self.assertEqual(original.read_text(),"unchanged")


if __name__=="__main__": unittest.main()
