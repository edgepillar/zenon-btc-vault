package main

import (
	"crypto/sha256"
	"errors"
	"math/big"
	"slices"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/constraint"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bitsha256"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/directfp"
)

type directReleaseTranscript struct {
	X, Y      directfp.Limbs
	Curve     directfp.G1Witness
	Challenge frontend.Variable
}

const releaseUniformBytes = 48

func init() { solver.RegisterHint(wideReleaseReductionWitness) }

func (c *directReleaseTranscript) Define(api frontend.API) error {
	if err := directfp.AssertFiniteG1(api, c.X, c.Y, c.Curve); err != nil {
		return err
	}
	var raw [64]bitsha256.Byte
	for i, coordinate := range []directfp.Limbs{c.X, c.Y} {
		for j := range coordinate {
			limb := api.ToBinary(coordinate[len(coordinate)-1-j], 64)
			for octet := range 8 {
				start := 8 * (7 - octet)
				copy(raw[32*i+8*j+octet][:], limb[start:start+8])
			}
		}
	}
	uniform := directCommitmentUniform(api, raw[:])
	var integer frontend.Variable = 0
	var octets [releaseUniformBytes]frontend.Variable
	for i, octet := range uniform {
		octets[i] = api.FromBinary(octet[:]...)
		integer = api.Add(api.Mul(integer, 256), octets[i])
	}
	if api.Compiler().Field().Cmp(fr.Modulus()) == 0 {
		api.AssertIsEqual(integer, c.Challenge)
		return nil
	}
	return assertWideReleaseReduction(api, integer, octets, c.Challenge)
}

func constantOctets(raw []byte) []bitsha256.Byte {
	out := make([]bitsha256.Byte, len(raw))
	for i, octet := range raw {
		out[i] = bitsha256.Constant(octet)
	}
	return out
}

// directCommitmentUniform implements the retained key's one-element
// RFC 9380 SHA-256 expansion with no public scalars in its transcript.
func directCommitmentUniform(api frontend.API, raw []bitsha256.Byte) []bitsha256.Byte {
	dst := constantOctets(append([]byte(constraint.CommitmentDst), byte(len(constraint.CommitmentDst))))
	b0 := bitsha256.Sum(api, slices.Concat(constantOctets(make([]byte, 64)), raw,
		constantOctets([]byte{0, releaseUniformBytes, 0}), dst))
	b1 := bitsha256.Sum(api, slices.Concat(b0[:], constantOctets([]byte{1}), dst))
	var mixed [32]bitsha256.Byte
	for i := range mixed {
		mixed[i] = bitsha256.XorByte(api, b0[i], b1[i])
	}
	b2 := bitsha256.Sum(api, slices.Concat(mixed[:], constantOctets([]byte{2}), dst))
	return slices.Concat(b1[:], b2[:releaseUniformBytes-len(b1)])
}

// assertWideReleaseReduction checks the same BN254 challenge in the wider
// circuit field. The two congruences determine the exact integer equality.
func assertWideReleaseReduction(api frontend.API, integer frontend.Variable, octets [releaseUniformBytes]frontend.Variable, challenge frontend.Variable) error {
	const lowWidth = 16
	const lowRadix = 1 << lowWidth
	modulus := fr.Modulus()
	limbs, err := api.Compiler().NewHint(wideReleaseReductionWitness, 2, octets[:]...)
	if err != nil {
		return err
	}
	quotient, carry := limbs[0], limbs[1]
	quotientBits := api.ToBinary(quotient, 131)
	challengeBits := api.ToBinary(challenge, fr.Bits)
	api.ToBinary(api.Sub(new(big.Int).Sub(modulus, big.NewInt(1)), challenge), fr.Bits)
	api.ToBinary(carry, lowWidth)
	api.AssertIsEqual(integer, api.Add(api.Mul(quotient, modulus), challenge))
	lowQuotient := api.FromBinary(quotientBits[:lowWidth]...)
	lowChallenge := api.FromBinary(challengeBits[:lowWidth]...)
	lowModulus := new(big.Int).And(modulus, big.NewInt(lowRadix-1))
	lowInteger := api.Add(api.Mul(octets[releaseUniformBytes-2], 256), octets[releaseUniformBytes-1])
	api.AssertIsEqual(api.Add(api.Mul(lowQuotient, lowModulus), lowChallenge), api.Add(lowInteger, api.Mul(lowRadix, carry)))
	// The absolute discrepancy is below 2^385. The BW6-761 scalar
	// modulus times 2^16 exceeds 2^392. The low equality stays below 2^32.
	return nil
}

func wideReleaseReductionWitness(_ *big.Int, in, out []*big.Int) error {
	if len(in) != releaseUniformBytes || len(out) != 2 {
		return errors.New("invalid release transcript reduction hint shape")
	}
	var bytes [releaseUniformBytes]byte
	for i, octet := range in {
		if octet.Sign() < 0 || octet.BitLen() > 8 {
			return errors.New("invalid release transcript octet")
		}
		bytes[i] = byte(octet.Uint64())
	}
	modulus := fr.Modulus()
	var value, remainder big.Int
	value.SetBytes(bytes[:])
	out[0].QuoRem(&value, modulus, &remainder)
	mask := big.NewInt((1 << 16) - 1)
	var lowQuotient, lowModulus, lowRemainder big.Int
	lowQuotient.And(out[0], mask)
	lowModulus.And(modulus, mask)
	lowRemainder.And(&remainder, mask)
	out[1].Mul(&lowQuotient, &lowModulus).Add(out[1], &lowRemainder).Rsh(out[1], 16)
	return nil
}

func TestRetainedReleaseProofDirectTranscript(t *testing.T) {
	cert := retainedReleaseCertificate(t)
	point := cert.proof.Commitments[0]
	message := point.Marshal()
	challenge, err := fr.Hash(message, []byte(constraint.CommitmentDst), 1)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := compilePath(ecc.BN254, "release-direct-commitment-transcript", &directReleaseTranscript{})
	if err != nil {
		t.Fatal(err)
	}
	source, ok := cs.(*bn254cs.R1CS)
	if !ok {
		t.Fatal("expected a BN254 R1CS")
	}
	rows, err := bqs.NewRowMeasurement(source, []fr.Element{fr.One()})
	if err != nil {
		t.Fatal(err)
	}
	if err := rows.RequireNoExternalCommitments(); err != nil {
		t.Fatal(err)
	}
	direct, err := rows.WithDerivedBooleanWidths()
	if err != nil {
		t.Fatal(err)
	}
	solve := func(p bn254.G1Affine, expected fr.Element) (any, error) {
		t.Helper()
		curve := directG1Assignment(p)
		witness, err := frontend.NewWitness(&directReleaseTranscript{
			X: curve.X, Y: curve.Y, Curve: curve.Curve, Challenge: expected,
		}, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		return cs.Solve(witness)
	}
	solved, err := solve(point, challenge[0])
	if err != nil {
		t.Fatal(err)
	}
	packed, err := direct.Pack(solved.(*bn254cs.R1CSSolution).W)
	if err != nil {
		t.Fatal(err)
	}
	if err := direct.CheckRows(packed); err != nil {
		t.Fatal(err)
	}
	rejectTranscript := func(p bn254.G1Affine, expected fr.Element) {
		t.Helper()
		_, err := solve(p, expected)
		var row *bn254cs.UnsatisfiedConstraintError
		if !errors.As(err, &row) || row.CID != cs.GetNbConstraints()-1 {
			t.Fatalf("the commitment challenge equality must refuse the control: %v", err)
		}
	}
	var changed bn254.G1Affine
	changed.Neg(&point)
	rejectTranscript(changed, challenge[0])
	sha := sha256.Sum256(message)
	var rawSHA fr.Element
	rawSHA.SetBytes(sha[:])
	rejectTranscript(point, rawSHA)
	t.Logf("DIRECT_RELEASE_TRANSCRIPT constraints=%d witness_bits=%d external_commitments=0 retained_point=true changed_commitment=rejected raw_sha256=rejected",
		cs.GetNbConstraints(), direct.WitnessBits())
}
