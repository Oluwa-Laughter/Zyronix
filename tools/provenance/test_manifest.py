import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from manifest import SOURCES,PUBLIC_INPUTS,create,verify,canonical,sha,json_file


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        for p in SOURCES:
            f=self.root/p
            f.parent.mkdir(parents=True,exist_ok=True)
            f.write_text(p)
        self.prover=self.root/"prover"
        self.prover.write_bytes(b"binary")
        self.pk=self.root/"pk.secret"
        self.pk.write_bytes(b"private key fixture")
        self.vk=self.root/"vk.json"
        self.key={"alpha":"11"*64,"beta":"22"*128,"gamma":"33"*128,"delta":"44"*128,"ic":["55"*64]*6}
        self.vk.write_text(json.dumps(self.key))
        self.shape={"format":"zyronix-r1cs-v1","public_inputs":PUBLIC_INPUTS,
                    "instance_variables":6,"witness_variables":1,"constraints":1,
                    "a":[[]],"b":[[]],"c":[[]]}
        self.patch=patch("manifest.invoke",side_effect=lambda p,cmd,*args:self.shape if cmd=="describe" else self.key)
        self.patch.start()
        self.manifest=create(self.root,self.prover,self.vk,self.pk)

    def tearDown(self):
        self.patch.stop()
        self.tmp.cleanup()

    def check(self,manifest=None,pk=True):
        return verify(self.manifest if manifest is None else manifest,self.root,self.prover,self.vk,self.pk if pk else None)

    def test_full_and_public_only(self):
        self.assertTrue(self.check()["proving_key_checked"])
        self.assertFalse(self.check(pk=False)["proving_key_checked"])
        self.assertFalse(self.check()["ceremony_verified"])

    def test_source_tampering(self):
        (self.root/SOURCES[0]).write_text("changed")
        with self.assertRaisesRegex(ValueError,"sources"): self.check()

    def test_key_tampering(self):
        k=copy.deepcopy(self.key)
        k["alpha"]="77"*64
        self.vk.write_text(json.dumps(k))
        with self.assertRaisesRegex(ValueError,"verification_key"): self.check()

    def test_private_key_tampering(self):
        self.pk.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError,"proving key"): self.check()

    def test_constraint_tampering(self):
        self.shape["a"]=[[[0,"00"*32]]]
        with self.assertRaisesRegex(ValueError,"constraints_sha256"): self.check()

    def test_binary_tampering(self):
        self.prover.write_bytes(b"other binary")
        with self.assertRaisesRegex(ValueError,"prover_sha256"): self.check()

    def test_manifest_cannot_claim_ceremony(self):
        m=dict(self.manifest,setup_status="ceremony_verified")
        with self.assertRaisesRegex(ValueError,"setup_status"): self.check(m)

    def test_unknown_manifest_fields(self):
        with self.assertRaisesRegex(ValueError,"schema"): self.check(dict(self.manifest,extra=True))

    def test_json_duplicate(self):
        self.vk.write_text('{"a":1,"a":2}')
        with self.assertRaisesRegex(ValueError,"duplicate"): json_file(self.vk)

    def test_canonical_hash(self):
        self.assertEqual(sha(canonical({"b":2,"a":1})),sha(canonical({"a":1,"b":2})))


if __name__=="__main__": unittest.main()
