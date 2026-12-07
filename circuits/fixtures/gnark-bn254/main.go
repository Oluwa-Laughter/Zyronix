// Generates test-only interoperability vectors. Setup randomness is never exported.
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend/groth16"
	groth16bn254 "github.com/consensys/gnark/backend/groth16/bn254"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/logger"
)

const (
	contractAddress = "CAIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDB3V"
	subjectAddress  = "GARCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCFRVX"
	// SHA-256 of the Soroban context tuple, with the first byte cleared.
	contextHex = "0064e5bba988b3569a4ede53ca746b90d488ae96c94248969972f2a89758524c"
)

var coefficients = [...]int64{2, 3, 4, 5}

type checksumCircuit struct {
	Inputs [5]frontend.Variable `gnark:",public"`
	Secret frontend.Variable
}

func (c *checksumCircuit) Define(api frontend.API) error {
	checksum := api.Mul(c.Secret, c.Secret)
	for i, weight := range coefficients {
		checksum = api.Add(checksum, api.Mul(c.Inputs[i], weight))
	}
	api.AssertIsEqual(checksum, c.Inputs[4])
	return nil
}

type proofBytes struct {
	A string `json:"a"`
	B string `json:"b"`
	C string `json:"c"`
}

type keyBytes struct {
	Alpha string   `json:"alpha"`
	Beta  string   `json:"beta"`
	Gamma string   `json:"gamma"`
	Delta string   `json:"delta"`
	IC    []string `json:"ic"`
}

type vector struct {
	Format        string     `json:"format"`
	Contract      string     `json:"contract"`
	Subject       string     `json:"subject"`
	PublicInputs  [5]string  `json:"public_inputs"`
	Proof         proofBytes `json:"proof"`
	VerifyingKey  keyBytes   `json:"verifying_key"`
	NonSubgroupG2 string     `json:"non_subgroup_g2"`
}

func main() {
	logger.Disable()
	if err := generate(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func generate() error {
	modulus := fr.Modulus()
	context, ok := new(big.Int).SetString(contextHex, 16)
	if !ok {
		return fmt.Errorf("invalid context constant")
	}
	inputs := [5]*big.Int{
		new(big.Int).Sub(modulus, big.NewInt(1)),
		big.NewInt(11),
		context,
		big.NewInt(4),
		big.NewInt(49),
	}
	for i, weight := range coefficients {
		term := new(big.Int).Mul(inputs[i], big.NewInt(weight))
		inputs[4].Add(inputs[4], term)
	}
	inputs[4].Mod(inputs[4], modulus)

	r1csSystem, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &checksumCircuit{})
	if err != nil {
		return err
	}
	provingKey, verifyingKey, err := groth16.Setup(r1csSystem)
	if err != nil {
		return err
	}
	assignment := checksumCircuit{Secret: 7}
	for i, value := range inputs {
		assignment.Inputs[i] = value
	}
	witness, err := frontend.NewWitness(&assignment, ecc.BN254.ScalarField())
	if err != nil {
		return err
	}
	publicWitness, err := witness.Public()
	if err != nil {
		return err
	}
	proof, err := groth16.Prove(r1csSystem, provingKey, witness)
	if err != nil {
		return err
	}
	if err := groth16.Verify(proof, verifyingKey, publicWitness); err != nil {
		return fmt.Errorf("gnark self-verification: %w", err)
	}

	proofPoints := proof.(*groth16bn254.Proof)
	key := verifyingKey.(*groth16bn254.VerifyingKey)
	if len(proofPoints.Commitments) != 0 || len(key.G1.K) != 6 {
		return fmt.Errorf("expected classic three-point Groth16 with six IC points")
	}

	// Map directly to the twist before gnark-crypto's subgroup clearing step.
	var u bn254.E2
	u.A0.SetUint64(1)
	u.A1.SetUint64(1)
	nonSubgroup := bn254.MapToCurve2(&u)
	if !nonSubgroup.IsOnCurve() || nonSubgroup.IsInSubGroup() {
		return fmt.Errorf("negative test point must be on the twist and outside G2's prime-order subgroup")
	}

	out := vector{
		Format:        "zyronix-gnark-bn254-groth16-v1",
		Contract:      contractAddress,
		Subject:       subjectAddress,
		Proof:         proofBytes{A: g1(proofPoints.Ar), B: g2(proofPoints.Bs), C: g1(proofPoints.Krs)},
		VerifyingKey:  keyBytes{Alpha: g1(key.G1.Alpha), Beta: g2(key.G2.Beta), Gamma: g2(key.G2.Gamma), Delta: g2(key.G2.Delta)},
		NonSubgroupG2: g2(nonSubgroup),
	}
	for i, input := range inputs {
		out.PublicInputs[i] = fmt.Sprintf("%064x", input)
	}
	for _, point := range key.G1.K {
		out.VerifyingKey.IC = append(out.VerifyingKey.IC, g1(point))
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(out)
}

func g1(point bn254.G1Affine) string {
	x, y := point.X.Bytes(), point.Y.Bytes()
	return hex.EncodeToString(x[:]) + hex.EncodeToString(y[:])
}

func g2(point bn254.G2Affine) string {
	x1, x0 := point.X.A1.Bytes(), point.X.A0.Bytes()
	y1, y0 := point.Y.A1.Bytes(), point.Y.A0.Bytes()
	return hex.EncodeToString(x1[:]) + hex.EncodeToString(x0[:]) +
		hex.EncodeToString(y1[:]) + hex.EncodeToString(y0[:])
}
