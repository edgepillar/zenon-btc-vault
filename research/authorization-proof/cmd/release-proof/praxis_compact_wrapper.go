package main

import (
	"errors"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	bls12377 "github.com/consensys/gnark-crypto/ecc/bls12-377"
	blsfp "github.com/consensys/gnark-crypto/ecc/bls12-377/fp"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-377/fr"
	groth377 "github.com/consensys/gnark/backend/groth16/bls12-377"
	bw6cs "github.com/consensys/gnark/constraint/bw6-761"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/algopts"
	"github.com/consensys/gnark/std/algebra/native/sw_bls12377"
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

func assertBLS377MillerResidue(api frontend.API, miller sw_bls12377.GT, compressedSquares bool) error {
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
	var power sw_bls12377.GT
	if compressedSquares {
		power.ExpX0(api, root)
	} else {
		power = root
		for bit := 62; bit >= 0; bit-- {
			power.CyclotomicSquare(api, power)
			if bls377Seed&(1<<bit) != 0 {
				power.Mul(api, power, root)
			}
		}
	}
	rootP.Frobenius(api, root)
	power.Mul(api, power, easy).AssertIsEqual(api, rootP)
	return nil
}

type compactPairingOptions struct {
	groupFixedLines, compressedSquares, seededMiller bool
	reuseMillerG2, fuseMillerSquare                  bool
}

type compactWrappedReleaseCircuit struct {
	Wrapper     wrappedReleaseCircuit
	FixedMiller sw_bls12377.GT        `gnark:"-"`
	Options     compactPairingOptions `gnark:"-"`
}

func (c *compactWrappedReleaseCircuit) checkPolynomialPedersen(api frontend.API) error {
	proof, key := &c.Wrapper.Proof, &c.Wrapper.Key.CommitmentKeys[0]
	commitment, opening := &proof.Commitments[0].G1El, &proof.CommitmentPok.G1El
	pairing := sw_bls12377.NewPairing(api)
	pairing.AssertIsOnG1(commitment)
	pairing.AssertIsOnG1(opening)
	return c.checkPairingProduct(api, []*sw_bls12377.G1Affine{commitment, opening},
		[]*sw_bls12377.G2Affine{&key.GSigmaNeg, &key.G}, nil)
}

func (c *compactWrappedReleaseCircuit) checkPairingProduct(api frontend.API, g1 []*sw_bls12377.G1Affine,
	g2 []*sw_bls12377.G2Affine, fixed *sw_bls12377.GT) error {
	var seed *sw_bls12377.GT
	var err error
	if c.Options.seededMiller {
		seed, err = bls377MillerSeed(api, g1, g2, fixed)
		if err != nil {
			return err
		}
	}
	miller, err := bls377PolynomialMiller(api, g1, g2, c.Options, seed)
	if err != nil {
		return err
	}
	if fixed != nil {
		miller.Mul(api, miller, *fixed)
	}
	if seed != nil {
		assertBLS377SeededMiller(api, miller, *seed)
		return nil
	}
	return assertBLS377MillerResidue(api, miller, c.Options.compressedSquares)
}

func (c *compactWrappedReleaseCircuit) Define(api frontend.API) error {
	api = binaryRangeAPI{api}
	curve, challenge, err := c.Wrapper.commitmentChallenge(api, c.checkPolynomialPedersen)
	if err != nil {
		return err
	}
	key, proof := &c.Wrapper.Key, &c.Wrapper.Proof
	linear := curve.ScalarMul(&key.G1.K[3], challenge, algopts.WithNoSubgroupMembershipCheck())
	linear = curve.AddUnified(linear, &proof.Commitments[0].G1El)
	pairing := sw_bls12377.NewPairing(api)
	c.Wrapper.checkProofG1(pairing)
	if !c.Options.reuseMillerG2 || proof.Bs.Lines != nil {
		pairing.AssertIsOnG2(&proof.Bs)
	}
	return c.checkPairingProduct(api, []*sw_bls12377.G1Affine{&proof.Ar, &proof.Krs, linear},
		[]*sw_bls12377.G2Affine{&proof.Bs, &key.G2.DeltaNeg, &key.G2.GammaNeg}, &c.FixedMiller)
}

func compileCompactWrappedRelease(instance digest, key *groth377.VerifyingKey, options compactPairingOptions) (*bw6cs.R1CS, error) {
	shape, err := wrappedReleaseShape(instance, key)
	if err != nil {
		return nil, err
	}
	var alphaNeg bls12377.G1Affine
	var gammaNeg bls12377.G2Affine
	alphaNeg.Neg(&key.G1.Alpha)
	gammaNeg.Neg(&key.G2.Gamma)
	miller, err := bls12377.MillerLoop([]bls12377.G1Affine{alphaNeg, wrapperInstancePoint(instance, key)},
		[]bls12377.G2Affine{key.G2.Beta, gammaNeg})
	if err != nil {
		return nil, err
	}
	cs, err := compilePath(ecc.BW6_761, "praxis-compact-wrapper", &compactWrappedReleaseCircuit{
		Wrapper: *shape, FixedMiller: sw_bls12377.NewGTEl(miller), Options: options,
	})
	if err != nil {
		return nil, err
	}
	return cs.(*bw6cs.R1CS), nil
}
