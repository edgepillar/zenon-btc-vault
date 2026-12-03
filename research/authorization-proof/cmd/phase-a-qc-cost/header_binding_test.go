package phaseaqccost

import (
	"crypto/sha3"
	"encoding/binary"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	bls "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	sw "github.com/consensys/gnark/std/algebra/emulated/sw_bls12381"
	circuitsha3 "github.com/consensys/gnark/std/hash/sha3"
	"github.com/consensys/gnark/std/math/uints"
)

const (
	momentumPreimageBytes = 208
	momentumHeightOffset  = 48
	momentumRootOffset    = 176
	blsSignatureDomain    = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_"
)

// The fixture signs the bare hash of a synthetic Momentum-shaped
// preimage to measure the cost of binding the message in-circuit.
type headerBinding struct {
	Height       [8]uints.U8  `gnark:",public"`
	Root         [32]uints.U8 `gnark:",public"`
	MomentumHash [32]uints.U8 `gnark:",public"`
	Preimage     [momentumPreimageBytes]uints.U8
	Signature    sw.G2Affine
}

type headerBindingCircuit struct {
	Header       headerBinding
	AggregateKey sw.G1Affine
}

func (c *headerBindingCircuit) Define(api frontend.API) error {
	return c.Header.assertSigned(api, &c.AggregateKey)
}

func (c *headerBinding) assertSigned(api frontend.API, aggregate *sw.G1Affine) error {
	bytes, err := uints.NewBytes(api)
	if err != nil {
		return err
	}
	hasher, err := circuitsha3.New256(api)
	if err != nil {
		return err
	}
	hasher.Write(c.Preimage[:])
	digest := hasher.Sum()
	for i := range c.Height {
		bytes.AssertIsEqual(c.Height[i], c.Preimage[momentumHeightOffset+i])
	}
	for i := range c.Root {
		bytes.AssertIsEqual(c.Root[i], c.Preimage[momentumRootOffset+i])
		bytes.AssertIsEqual(c.MomentumHash[i], digest[i])
	}
	g2, err := sw.NewG2(api)
	if err != nil {
		return err
	}
	point, err := g2.HashToG2(digest, []byte(blsSignatureDomain))
	if err != nil {
		return err
	}
	return assertFixturePairing(api, aggregate, point, &c.Signature)
}

func fixtureMomentumPreimage() [momentumPreimageBytes]byte {
	var preimage [momentumPreimageBytes]byte
	binary.BigEndian.PutUint64(preimage[0:8], 3)
	binary.BigEndian.PutUint64(preimage[8:16], 1777)
	binary.BigEndian.PutUint64(preimage[48:56], 144)
	binary.BigEndian.PutUint64(preimage[56:64], 1_700_000_000)
	for _, field := range []struct {
		offset int
		label  string
	}{
		{16, "previous momentum"}, {64, "data"}, {96, "content"},
		{128, "changes"}, {176, "selected state"},
	} {
		value := sha3.Sum256([]byte(field.label))
		copy(preimage[field.offset:], value[:])
	}
	return preimage
}

func fixtureHeader(preimage [momentumPreimageBytes]byte, digest [32]byte, signature bls.G2Affine) headerBinding {
	fixture := headerBinding{Signature: sw.NewG2Affine(signature)}
	copy(fixture.Height[:], uints.NewU8Array(preimage[momentumHeightOffset:momentumHeightOffset+8]))
	copy(fixture.Root[:], uints.NewU8Array(preimage[momentumRootOffset:]))
	copy(fixture.MomentumHash[:], uints.NewU8Array(digest[:]))
	copy(fixture.Preimage[:], uints.NewU8Array(preimage[:]))
	return fixture
}

func TestPhaseAHeaderBindingCost(t *testing.T) {
	preimage := fixtureMomentumPreimage()
	digest := sha3.Sum256(preimage[:])
	point, err := bls.HashToG2(digest[:], []byte(blsSignatureDomain))
	if err != nil {
		t.Fatal(err)
	}
	key, signature := signFixtureMessage(&point)

	valid := headerBindingCircuit{
		Header:       fixtureHeader(preimage, digest, signature),
		AggregateKey: sw.NewG1Affine(key),
	}

	wrongHeight := valid
	wrongHeight.Header.Height[7] = uints.NewU8(145)
	wrongRoot := valid
	wrongRoot.Header.Root[31] = uints.NewU8(preimage[momentumPreimageBytes-1] ^ 1)
	changedAndRehashed := valid
	changedPreimage := preimage
	changedPreimage[momentumPreimageBytes-1] ^= 1
	changedHash := sha3.Sum256(changedPreimage[:])
	changedAndRehashed.Header = fixtureHeader(changedPreimage, changedHash, signature)

	start := time.Now()
	field := ecc.BN254.ScalarField()
	circuit, err := frontend.Compile(field, r1cs.NewBuilder, &headerBindingCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PHASE_A_HEADER_COMPILE constraints=%d duration=%s", circuit.GetNbConstraints(), time.Since(start))

	for _, tc := range []struct {
		name       string
		assignment headerBindingCircuit
		want       bool
	}{
		{"signed_momentum", valid, true},
		{"different_public_height", wrongHeight, false},
		{"different_public_root", wrongRoot, false},
		{"rehashed_momentum_with_original_signature", changedAndRehashed, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			witness, err := frontend.NewWitness(&tc.assignment, field)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			if err := circuit.IsSolved(witness); (err == nil) != tc.want {
				t.Fatalf("BN254 header result %v, expected %v (error %v)", err == nil, tc.want, err)
			}
			t.Logf("PHASE_A_HEADER_SOLVE accepted=%t duration=%s", tc.want, time.Since(start))
		})
	}
}
