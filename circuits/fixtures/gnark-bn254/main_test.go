package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	groth16bn254 "github.com/consensys/gnark/backend/groth16/bn254"
)

func TestCheckedInVector(t *testing.T) {
	data, err := os.ReadFile("vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture vector
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.Format != "zyronix-gnark-bn254-groth16-v1" || len(fixture.VerifyingKey.IC) != 6 {
		t.Fatal("unexpected fixture format or verifying-key shape")
	}
	if fixture.Contract != contractAddress || fixture.Subject != subjectAddress || fixture.PublicInputs[2] != contextHex {
		t.Fatal("fixture context metadata changed")
	}

	decode := func(encoded string, width int) []byte {
		t.Helper()
		raw, err := hex.DecodeString(encoded)
		if err != nil || len(raw) != width {
			t.Fatalf("invalid fixed-width hex: got %d bytes, expected %d, error: %v", len(raw), width, err)
		}
		return raw
	}
	readPoint := func(dst interface{ SetBytes([]byte) (int, error) }, encoded string, width int) {
		t.Helper()
		size, err := dst.SetBytes(decode(encoded, width))
		if err != nil || size != width {
			t.Fatalf("invalid uncompressed curve point: got %d bytes, expected %d, error: %v", size, width, err)
		}
	}
	proof := new(groth16bn254.Proof)
	readPoint(&proof.Ar, fixture.Proof.A, 64)
	readPoint(&proof.Bs, fixture.Proof.B, 128)
	readPoint(&proof.Krs, fixture.Proof.C, 64)

	key := new(groth16bn254.VerifyingKey)
	readPoint(&key.G1.Alpha, fixture.VerifyingKey.Alpha, 64)
	readPoint(&key.G2.Beta, fixture.VerifyingKey.Beta, 128)
	readPoint(&key.G2.Gamma, fixture.VerifyingKey.Gamma, 128)
	readPoint(&key.G2.Delta, fixture.VerifyingKey.Delta, 128)
	key.G1.K = make([]bn254.G1Affine, len(fixture.VerifyingKey.IC))
	for i, point := range fixture.VerifyingKey.IC {
		readPoint(&key.G1.K[i], point, 64)
	}
	if err := key.Precompute(); err != nil {
		t.Fatal(err)
	}

	inputs := make(fr.Vector, len(fixture.PublicInputs))
	for i, input := range fixture.PublicInputs {
		if err := inputs[i].SetBytesCanonical(decode(input, 32)); err != nil {
			t.Fatalf("public input %d: %v", i, err)
		}
	}
	if err := groth16bn254.Verify(proof, key, inputs); err != nil {
		t.Fatalf("checked-in proof rejected by gnark: %v", err)
	}

	var u bn254.E2
	u.A0.SetUint64(1)
	u.A1.SetUint64(1)
	nonSubgroup := bn254.MapToCurve2(&u)
	if !nonSubgroup.IsOnCurve() || nonSubgroup.IsInSubGroup() || g2(nonSubgroup) != fixture.NonSubgroupG2 {
		t.Fatal("negative G2 fixture fails the expected twist and subgroup predicates")
	}
}
