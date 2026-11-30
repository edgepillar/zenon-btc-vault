package main

import (
	"errors"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	bls12377 "github.com/consensys/gnark-crypto/ecc/bls12-377"
	blsfp "github.com/consensys/gnark-crypto/ecc/bls12-377/fp"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-377/fr"
	bw6fr "github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	groth377 "github.com/consensys/gnark/backend/groth16/bls12-377"
	bw6cs "github.com/consensys/gnark/constraint/bw6-761"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/algopts"
	"github.com/consensys/gnark/std/algebra/native/sw_bls12377"
	"github.com/consensys/gnark/std/commitments/pedersen"
	stdgroth16 "github.com/consensys/gnark/std/recursion/groth16"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/praxis"
)

const bls377Seed uint64 = 0x8508c00000000001

func bls377GTCoordinates(value *sw_bls12377.GT) [12]*frontend.Variable {
	return [12]*frontend.Variable{
		&value.C0.B0.A0, &value.C1.B0.A0, &value.C0.B1.A0, &value.C1.B1.A0,
		&value.C0.B2.A0, &value.C1.B2.A0, &value.C0.B0.A1, &value.C1.B0.A1,
		&value.C0.B1.A1, &value.C1.B1.A1, &value.C0.B2.A1, &value.C1.B2.A1,
	}
}

func nativeBLS377GTCoordinates(value *bls12377.GT) [12]*blsfp.Element {
	return [12]*blsfp.Element{
		&value.C0.B0.A0, &value.C1.B0.A0, &value.C0.B1.A0, &value.C1.B1.A0,
		&value.C0.B2.A0, &value.C1.B2.A0, &value.C0.B0.A1, &value.C1.B0.A1,
		&value.C0.B1.A1, &value.C1.B1.A1, &value.C0.B2.A1, &value.C1.B2.A1,
	}
}

func init() { solver.RegisterHint(bls377ResidueRoot) }

func bls377ResidueRoot(_ *big.Int, input, output []*big.Int) error {
	p, r := blsfp.Modulus(), blsfr.Modulus()
	var p2, order, cofactor, remainder big.Int
	p2.Mul(p, p)
	order.Mul(&p2, &p2).Sub(&order, &p2).Add(&order, big.NewInt(1))
	cofactor.QuoRem(&order, r, &remainder)
	exponent := new(big.Int).Sub(p, new(big.Int).SetUint64(bls377Seed))
	if remainder.Sign() != 0 || new(big.Int).Mod(exponent, r).Sign() != 0 {
		return errors.New("the residue exponents must be divisible by the BLS12-377 scalar order")
	}
	inverse := new(big.Int).ModInverse(exponent, &cofactor)
	if inverse == nil {
		return errors.New("the BLS12-377 residue exponent must be invertible modulo the cyclotomic cofactor")
	}
	var easy, root bls12377.GT
	for i, coefficient := range nativeBLS377GTCoordinates(&easy) {
		coefficient.SetBigInt(input[i])
	}
	root.Exp(easy, inverse)
	for i, coefficient := range nativeBLS377GTCoordinates(&root) {
		coefficient.BigInt(output[i])
	}
	return nil
}

func assertBLS377MillerResidue(api frontend.API, miller sw_bls12377.GT) error {
	// Project M into the order-p^4-p^2+1 cyclotomic group using
	// t = M^((p^6-1)(p^2+1)). The checked inverse requires M != 0.
	var inverse, conjugate, easy, easyP2 sw_bls12377.GT
	inverse.Inverse(api, miller)
	conjugate.Conjugate(api, miller)
	easy.Mul(api, conjugate, inverse)
	easyP2.FrobeniusSquare(api, easy)
	easy.Mul(api, easyP2, easy)
	var inputs [12]frontend.Variable
	for i, coefficient := range bls377GTCoordinates(&easy) {
		inputs[i] = *coefficient
	}
	hint, err := api.Compiler().NewHint(bls377ResidueRoot, len(inputs), inputs[:]...)
	if err != nil {
		return err
	}
	var root, rootP, rootP2, rootP4 sw_bls12377.GT
	for i, coefficient := range bls377GTCoordinates(&root) {
		*coefficient = hint[i]
	}
	inverse.Inverse(api, root)
	rootP2.FrobeniusSquare(api, root)
	rootP4.FrobeniusSquare(api, rootP2).Mul(api, rootP4, root)
	rootP4.AssertIsEqual(api, rootP2)

	// gcd(p-x, p^4-p^2+1)=r. Thus t = w^(p-x) for a nonzero
	// cyclotomic w is exactly the condition that t has trivial pairing.
	power := root
	for bit := 62; bit >= 0; bit-- {
		power.CyclotomicSquare(api, power)
		if bls377Seed&(1<<bit) != 0 {
			power.Mul(api, power, root)
		}
	}
	rootP.Frobenius(api, root)
	power.Mul(api, power, easy).AssertIsEqual(api, rootP)
	return nil
}

type foldedPairingMode string

const (
	foldedNative            foldedPairingMode = "native"
	foldedPolynomialGroth16 foldedPairingMode = "polynomial-groth16"
	foldedPolynomialBoth    foldedPairingMode = "polynomial-groth16-and-pedersen"
)

type foldedWrapperCircuit struct {
	Wrapper     wrappedReleaseCircuit
	FixedMiller sw_bls12377.GT    `gnark:"-"`
	Mode        foldedPairingMode `gnark:"-"`
}

func (c *foldedWrapperCircuit) checkPolynomialPedersen(api frontend.API) error {
	proof, key := &c.Wrapper.Proof, &c.Wrapper.Key.CommitmentKeys[0]
	commitment, opening := &proof.Commitments[0].G1El, &proof.CommitmentPok.G1El
	pairing := sw_bls12377.NewPairing(api)
	pairing.AssertIsOnG1(commitment)
	pairing.AssertIsOnG1(opening)
	miller, err := bls377PolynomialMiller(api, []*sw_bls12377.G1Affine{commitment, opening},
		[]*sw_bls12377.G2Affine{&key.GSigmaNeg, &key.G})
	if err != nil {
		return err
	}
	return assertBLS377MillerResidue(api, miller)
}

func (c *foldedWrapperCircuit) Define(api frontend.API) error {
	api = binaryRangeAPI{api}
	check := c.Wrapper.checkPedersen
	if c.Mode == foldedPolynomialBoth {
		check = c.checkPolynomialPedersen
	}
	curve, challenge, err := c.Wrapper.commitmentChallenge(api, check)
	if err != nil {
		return err
	}
	key, proof := &c.Wrapper.Key, &c.Wrapper.Proof
	linear := curve.ScalarMul(&key.G1.K[3], challenge, algopts.WithNoSubgroupMembershipCheck())
	linear = curve.AddUnified(linear, &proof.Commitments[0].G1El)
	pairing := c.Wrapper.proofPairing(api)
	g1 := []*sw_bls12377.G1Affine{&proof.Ar, &proof.Krs, linear}
	g2 := []*sw_bls12377.G2Affine{&proof.Bs, &key.G2.DeltaNeg, &key.G2.GammaNeg}
	var miller sw_bls12377.GT
	if c.Mode != foldedNative {
		miller, err = bls377PolynomialMiller(api, g1, g2)
	} else {
		var loop *sw_bls12377.GT
		loop, err = pairing.MillerLoop(g1, g2)
		if err == nil {
			miller = *loop
		}
	}
	if err != nil {
		return err
	}
	miller.Mul(api, miller, c.FixedMiller)
	return assertBLS377MillerResidue(api, miller)
}

func compileFoldedWrapper(instance digest, key *groth377.VerifyingKey, mode foldedPairingMode) (*bw6cs.R1CS, error) {
	fixed, err := stdgroth16.ValueOfVerifyingKeyFixed[sw_bls12377.G1Affine, sw_bls12377.G2Affine, sw_bls12377.GT](key)
	if err != nil {
		return nil, err
	}
	placeholder := segmentProof{Commitments: make([]pedersen.Commitment[sw_bls12377.G1Affine], 1)}
	shape := wrapperShape(instance, key, fixed, placeholder)
	var alphaNeg bls12377.G1Affine
	var gammaNeg bls12377.G2Affine
	alphaNeg.Neg(&key.G1.Alpha)
	gammaNeg.Neg(&key.G2.Gamma)
	miller, err := bls12377.MillerLoop([]bls12377.G1Affine{alphaNeg, wrapperInstancePoint(instance, key)},
		[]bls12377.G2Affine{key.G2.Beta, gammaNeg})
	if err != nil {
		return nil, err
	}
	cs, err := compilePath(ecc.BW6_761, "praxis-folded-wrapper", &foldedWrapperCircuit{
		Wrapper: *shape, FixedMiller: sw_bls12377.NewGTEl(miller), Mode: mode,
	})
	if err != nil {
		return nil, err
	}
	return cs.(*bw6cs.R1CS), nil
}

func TestPraxisFoldedWrapperPairing(t *testing.T) {
	instance, key, proof := wrapperLayoutProof(t)
	for _, mode := range []foldedPairingMode{foldedNative, foldedPolynomialGroth16, foldedPolynomialBoth} {
		t.Run(string(mode), func(t *testing.T) { checkPraxisFoldedWrapper(t, instance, key, proof, mode) })
	}
}

func checkPraxisFoldedWrapper(t *testing.T, instance digest, key *groth377.VerifyingKey, proof *groth377.Proof, mode foldedPairingMode) *bqs.WideLinkedSystem {
	t.Helper()
	witness, err := wrappedPraxisWitness(proof)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := compileFoldedWrapper(instance, key, mode)
	if err != nil {
		t.Fatal(err)
	}
	base, err := wrappedPraxisBase(cs)
	if err != nil {
		t.Fatal(err)
	}
	statement, err := base.SubstituteProducts(wideReleaseProductBudget)
	if err != nil {
		t.Fatal(err)
	}
	packed, err := statement.Pack(witness.Vector().(bw6fr.Vector))
	if err != nil {
		t.Fatal(err)
	}
	if err := statement.CheckRows(packed); err != nil {
		t.Fatal(err)
	}
	size, err := praxis.CiphertextSize(releasePraxisParameters(), statement, 35)
	if err != nil {
		t.Fatal(err)
	}
	changed := instance
	changed[31] ^= 1
	wrong, err := compileFoldedWrapper(changed, key, mode)
	if err != nil {
		t.Fatal(err)
	}
	if err := wrong.IsSolved(witness); err == nil {
		t.Fatal("the folded pairing accepted a changed public instance")
	}
	badProof := *proof
	badProof.CommitmentPok.Neg(&badProof.CommitmentPok)
	bad, err := wrappedPraxisWitness(&badProof)
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.IsSolved(bad); err == nil {
		t.Fatal("the folded pairing accepted a changed commitment opening")
	}
	t.Logf("PRAXIS_FOLDED_WRAPPER mode=%s raw_rows=%d retained_rows=%d witness_bits=%d ciphertext_bytes=%d changed_instance=rejected changed_opening=rejected",
		mode, cs.GetNbConstraints(), statement.Constraints(), statement.WitnessBits(), size)
	return statement
}
