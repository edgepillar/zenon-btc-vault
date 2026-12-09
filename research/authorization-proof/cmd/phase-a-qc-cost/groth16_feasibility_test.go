package phaseaqccost

import (
	"fmt"
	"io"
	"math/big"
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

func groth16CommitteeSize(t *testing.T, sizes ...int) int {
	t.Helper()
	if os.Getenv("PHASE_A_GROTH16") != "1" {
		t.Skip("select the Phase A Groth16 hosted measurement")
	}
	size, err := strconv.Atoi(os.Getenv("PHASE_A_COMMITTEE_SIZE"))
	if err != nil || !slices.Contains(sizes, size) {
		t.Fatalf("select one Groth16 committee size from %v", sizes)
	}
	return size
}

// measureGroth16 compiles the profile, performs real setup, proves the valid
// assignment and requires verification to refuse the changed public inputs.
// Serialized key sizes are counted through io.Discard.
func measureGroth16(t *testing.T, name string, size int, profile, valid, changed frontend.Circuit, control string) {
	t.Helper()
	field := ecc.BN254.ScalarField()
	start := time.Now()
	circuit, err := frontend.Compile(field, r1cs.NewBuilder, profile)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PHASE_A_GROTH16_COMPILE circuit=%s size=%d constraints=%d duration_ms=%d",
		name, size, circuit.GetNbConstraints(), time.Since(start).Milliseconds())

	witness, err := frontend.NewWitness(valid, field)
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
	t.Logf("PHASE_A_GROTH16_SETUP circuit=%s size=%d duration_ms=%d pk_bytes=%d vk_bytes=%d",
		name, size, setup.Milliseconds(), pkBytes, vkBytes)

	debug.FreeOSMemory()
	start = time.Now()
	proof, err := groth16.Prove(circuit, pk, witness)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PHASE_A_GROTH16_PROVE circuit=%s size=%d duration_ms=%d", name, size, time.Since(start).Milliseconds())
	start = time.Now()
	if err := groth16.Verify(proof, vk, public); err != nil {
		t.Fatal(err)
	}
	t.Logf("PHASE_A_GROTH16_VERIFY circuit=%s size=%d duration_us=%d", name, size, time.Since(start).Microseconds())

	changedPublic, err := frontend.NewWitness(changed, field, frontend.PublicOnly())
	if err != nil {
		t.Fatal(err)
	}
	if err := groth16.Verify(proof, vk, changedPublic); err == nil {
		t.Fatalf("Groth16 accepted the %s circuit proof with %s", name, control)
	}
	t.Logf("PHASE_A_GROTH16_CONTROL circuit=%s size=%d %s=refused", name, size, control)
}

func TestPhaseAGroth16Feasibility(t *testing.T) {
	size := groth16CommitteeSize(t, 8, 32)
	profile := newCommittedCommittee(size)
	valid := committedWitness(t, fullWidthCommittee(size), fixtureMomentumPreimage())
	changed := valid
	changed.Signers = slices.Clone(valid.Signers)
	changed.Signers[0] = 0
	measureGroth16(t, "monolithic", size, &profile, &valid, &changed, "changed_signers")
}

// The split profiles are measured at every scaled committee size. Each size
// and circuit runs in its own process and hosted runner.
func TestPhaseAEpochRosterGroth16(t *testing.T) {
	size := groth16CommitteeSize(t, 8, 32, 64, 100)
	profile := newEpochRoster(size)
	roster := committeeRoster(fullWidthCommittee(size), fixtureMomentumPreimage())
	valid := roster.epochWitness()
	changed := valid
	changed.Commitment = new(big.Int).Add(valid.Commitment.(*big.Int), big.NewInt(1))
	measureGroth16(t, "epoch", size, &profile, &valid, &changed, "changed_commitment")
}

func TestPhaseACheckpointQuorumGroth16(t *testing.T) {
	size := groth16CommitteeSize(t, 8, 32, 64, 100)
	profile := newCheckpointQuorum(size)
	preimage := fixtureMomentumPreimage()
	members := fullWidthCommittee(size)
	valid := checkpointWitness(t, members, preimage)
	members[size-1].weight = new(big.Int).Add(members[size-1].weight, big.NewInt(1))
	changed := valid
	changed.Commitment = committeeRoster(members, preimage).commitment()
	measureGroth16(t, "checkpoint", size, &profile, &valid, &changed, "other_roster_commitment")
}

// Each segment position of the segmented epoch proof has its own circuit and
// is measured in its own process. The control changes the boundary that links
// the segment to its neighbour, or the commitment of a single segment.
func TestPhaseAEpochSegmentGroth16(t *testing.T) {
	size := groth16CommitteeSize(t, 8, 32, 64, 100)
	segments := rosterSegments(size, epochSegmentMembers)
	position := segmentPosition(t, len(segments))
	segment := segments[position]
	profile := newEpochSegment(segment)
	valid := committeeRoster(fullWidthCommittee(size), fixtureMomentumPreimage()).segmentWitnesses(segments)[position]
	changed := valid.clone()
	increment := func(value frontend.Variable) frontend.Variable {
		return new(big.Int).Add(value.(*big.Int), big.NewInt(1))
	}
	var control string
	switch {
	case !segment.first():
		changed.Incoming[0], control = increment(valid.Incoming[0]), "changed_incoming_boundary"
	case !segment.last():
		changed.Outgoing[0], control = increment(valid.Outgoing[0]), "changed_outgoing_boundary"
	default:
		changed.Commitment[0], control = increment(valid.Commitment[0]), "changed_commitment"
	}
	measureGroth16(t, fmt.Sprintf("epoch-segment-%d", position), size, &profile, &valid, &changed, control)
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
	size := groth16CommitteeSize(t, 8, 32)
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
