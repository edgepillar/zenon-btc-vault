package phaseaqccost

import (
	"io"
	"os"
	"runtime/debug"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	bls "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	sw "github.com/consensys/gnark/std/algebra/emulated/sw_bls12381"
	circuitsha3 "github.com/consensys/gnark/std/hash/sha3"
	"github.com/consensys/gnark/std/math/uints"
)

func groth16CommitteeSize(t *testing.T) int {
	t.Helper()
	if os.Getenv("PHASE_A_GROTH16") != "1" {
		t.Skip("select the Phase A Groth16 hosted measurement")
	}
	size, err := strconv.Atoi(os.Getenv("PHASE_A_COMMITTEE_SIZE"))
	if err != nil || (size != 8 && size != 32) {
		t.Fatal("select one Groth16 committee size: 8 or 32")
	}
	return size
}

func TestPhaseAGroth16Feasibility(t *testing.T) {
	size := groth16CommitteeSize(t)
	field := ecc.BN254.ScalarField()
	profile := newCommittedCommittee(size)
	start := time.Now()
	circuit, err := frontend.Compile(field, r1cs.NewBuilder, &profile)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PHASE_A_GROTH16_COMPILE size=%d constraints=%d duration_ms=%d",
		size, circuit.GetNbConstraints(), time.Since(start).Milliseconds())

	valid := committedWitness(t, fullWidthCommittee(size), fixtureMomentumPreimage())
	witness, err := frontend.NewWitness(&valid, field)
	if err != nil {
		t.Fatal(err)
	}
	public, err := witness.Public()
	if err != nil {
		t.Fatal(err)
	}
	debug.FreeOSMemory()
	start = time.Now()
	pk, vk, err := groth16.Setup(circuit)
	if err != nil {
		t.Fatal(err)
	}
	setup := time.Since(start)
	pkBytes, err := pk.WriteTo(io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	vkBytes, err := vk.WriteTo(io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PHASE_A_GROTH16_SETUP size=%d duration_ms=%d pk_bytes=%d vk_bytes=%d",
		size, setup.Milliseconds(), pkBytes, vkBytes)

	debug.FreeOSMemory()
	start = time.Now()
	proof, err := groth16.Prove(circuit, pk, witness)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PHASE_A_GROTH16_PROVE size=%d duration_ms=%d", size, time.Since(start).Milliseconds())
	start = time.Now()
	if err := groth16.Verify(proof, vk, public); err != nil {
		t.Fatal(err)
	}
	t.Logf("PHASE_A_GROTH16_VERIFY size=%d duration_us=%d", size, time.Since(start).Microseconds())

	changed := valid
	changed.Signers = slices.Clone(valid.Signers)
	changed.Signers[0] = 0
	changedPublic, err := frontend.NewWitness(&changed, field, frontend.PublicOnly())
	if err != nil {
		t.Fatal(err)
	}
	if err := groth16.Verify(proof, vk, changedPublic); err == nil {
		t.Fatal("Groth16 accepted a changed public signer set")
	}
	t.Logf("PHASE_A_GROTH16_CONTROL size=%d changed_signers=refused", size)
}

// Compile these components separately from the proving process. They retain
// their own range checks, so their counts are useful for sizing rather than
// an additive attribution of the full circuit.
type committeeHashCost struct {
	Context [16]uints.U8
	Members []uints.U8
	Digest  [32]uints.U8
}

func (c *committeeHashCost) Define(api frontend.API) error {
	bytes, err := uints.NewBytes(api)
	if err != nil {
		return err
	}
	hasher, err := circuitsha3.New256(api)
	if err != nil {
		return err
	}
	hasher.Write(uints.NewU8Array([]byte(committeeDomain)))
	hasher.Write(c.Context[:])
	hasher.Write(c.Members)
	for i, value := range hasher.Sum() {
		bytes.AssertIsEqual(value, c.Digest[i])
	}
	return nil
}

type committeeG1Cost struct {
	Keys []sw.G1Affine
}

func (c *committeeG1Cost) Define(api frontend.API) error {
	g1, err := sw.NewG1(api)
	if err != nil {
		return err
	}
	for i := range c.Keys {
		g1.AssertIsOnG1(&c.Keys[i])
	}
	return nil
}

func TestPhaseAGroth16Components(t *testing.T) {
	size := groth16CommitteeSize(t)
	memberBytes := len((&bls.G1Affine{}).RawBytes()) + len(committedMember{}.Weight)
	for _, component := range []struct {
		name    string
		profile frontend.Circuit
	}{
		{"sha3_commitment", &committeeHashCost{Members: make([]uints.U8, size*memberBytes)}},
		{"g1_membership", &committeeG1Cost{Keys: make([]sw.G1Affine, size)}},
	} {
		circuit, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, component.profile)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("PHASE_A_GROTH16_COMPONENT size=%d name=%s constraints=%d",
			size, component.name, circuit.GetNbConstraints())
	}
}
