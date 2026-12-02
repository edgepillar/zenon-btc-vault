package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	groth254 "github.com/consensys/gnark/backend/groth16/bn254"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/directfp"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/praxis"
)

const (
	sp1Groth16KeySHA = "4388a21c687fdd5f218d7e3d13190cac4c5355818d3605fd5fb811df468ee696"
	sp1ProgramKey    = "004e38a45e9b0c0f3f007a149dddeb9b4d2c682a47977bc75aa56b2e63013511"
	sp1RecursionRoot = "002f850ee998974d6cc00e50cd0814b098c05bfade466d28573240d057f25352"

	sp1ProofHeaderBytes = 4 + 3*fr.Bytes
	sp1ProofBytes       = sp1ProofHeaderBytes + 2*bn254.SizeOfG1AffineUncompressed + bn254.SizeOfG2AffineUncompressed

	sp1PraxisProductBudget = 1023
	sp1PraxisSearchRange   = 1_736_375_024_658_487

	// Necessary Lemma B.7 (I5) limit at the fixed search range and lambda=100.
	// Reproduced by praxis_parameter_check.py --bn254-envelope.
	sp1PraxisWitnessLimit = 470_756
)

type sp1ReleaseStatement struct {
	key          groth254.VerifyingKey
	inputs       fr.Vector
	publicKSum   bn254.G1Affine
	millerLayout sp1MillerLayout
	lowRows      directfp.FoldedLowRowOptions
}

func loadSP1ReleaseStatement(path string, instance, proofBKey digest) (*sp1ReleaseStatement, error) {
	raw, err := readPinned(path, sp1Groth16KeySHA, 492)
	if err != nil {
		return nil, err
	}
	statement := new(sp1ReleaseStatement)
	buffer := bytes.NewReader(raw)
	if _, err := statement.key.ReadFrom(buffer); err != nil || buffer.Len() != 0 {
		return nil, errors.New("invalid SP1 Groth16 key")
	}
	key := &statement.key
	if len(key.G1.K) != 6 || len(key.CommitmentKeys) != 0 || len(key.PublicAndCommitmentCommitted) != 0 {
		return nil, errors.New("expected an SP1 three-point verifier with five public inputs")
	}

	// The guest commits to the release instance followed by the Proof B key digest.
	var journal [64]byte
	copy(journal[:32], instance[:])
	copy(journal[32:], proofBKey[:])
	hash := sha256.Sum256(journal[:])
	hash[0] &= 0x1f
	program, err := decodeDigest(sp1ProgramKey)
	if err != nil {
		return nil, err
	}
	root, err := decodeDigest(sp1RecursionRoot)
	if err != nil {
		return nil, err
	}
	// SP1 orders the program key, journal, exit code, recursion root and nonce.
	statement.inputs = make(fr.Vector, 5)
	for _, input := range []struct {
		index int
		bytes [32]byte
	}{{0, program}, {1, hash}, {3, root}} {
		if err := statement.inputs[input.index].SetBytesCanonical(input.bytes[:]); err != nil {
			return nil, errors.New("invalid SP1 public scalar")
		}
	}
	if _, err := statement.publicKSum.MultiExp(key.G1.K[1:], statement.inputs, ecc.MultiExpConfig{}); err != nil {
		return nil, err
	}
	statement.publicKSum.Add(&statement.publicKSum, &key.G1.K[0])
	if statement.publicKSum.IsInfinity() {
		return nil, errors.New("the registered SP1 input sum must be finite")
	}
	return statement, nil
}

func (s *sp1ReleaseStatement) verifyOuterProof(raw []byte) (*groth254.Proof, error) {
	keyHash, err := decodeDigest(sp1Groth16KeySHA)
	if err != nil {
		return nil, err
	}
	proof, err := decodeSP1Groth16Proof(raw, keyHash, s.inputs[3].Bytes())
	if err != nil {
		return nil, err
	}
	if err := groth254.Verify(&proof, &s.key, s.inputs); err != nil {
		return nil, fmt.Errorf("the SP1 outer proof did not verify: %w", err)
	}
	return &proof, nil
}

type sp1MillerLayout uint8

const (
	sp1MillerRegular sp1MillerLayout = iota
	sp1MillerWindowed
	sp1MillerSplitDigits
	sp1MillerUnitResidue
	sp1MillerAdaptiveDigits
	sp1MillerGroupedPairBounds
	sp1MillerGroupedStepBounds
	sp1MillerPackedNarrowDigits
	sp1MillerPackedFiveByOneDigits
)

// relation compiles public parameters with placeholder points when proof is nil.
// Supply a native-verified outer proof to construct the assigned relation.
func (s *sp1ReleaseStatement) relation(proof *groth254.Proof) (*bqs.LinkedSystem, *linkedRelease, fr.Vector, error) {
	return s.relationWithWindow(proof, &sp1WindowSchedule)
}

func (s *sp1ReleaseStatement) relationWithWindow(proof *groth254.Proof, schedule *millerWindowSchedule) (*bqs.LinkedSystem, *linkedRelease, fr.Vector, error) {
	layout := s.millerLayout
	link := &linkedRelease{
		wires: make(map[string]int), publicOnly: proof == nil, foldFixedLines: true, lowRows: s.lowRows,
	}
	if proof == nil {
		_, _, g1, g2 := bn254.Generators()
		proof = &groth254.Proof{Ar: g1, Krs: g1, Bs: g2}
	}
	var alphaNeg bn254.G1Affine
	var gammaNeg, deltaNeg bn254.G2Affine
	alphaNeg.Neg(&s.key.G1.Alpha)
	gammaNeg.Neg(&s.key.G2.Gamma)
	deltaNeg.Neg(&s.key.G2.Delta)
	fixed, err := bn254.MillerLoopFixedQ([]bn254.G1Affine{alphaNeg, s.publicKSum},
		[]millerLineTable{bn254.PrecomputeLines(s.key.G2.Beta), bn254.PrecomputeLines(gammaNeg)})
	if err != nil {
		return nil, nil, nil, err
	}
	if layout != sp1MillerRegular {
		if err := directfp.ValidateMillerG2Window(schedule.digits[:], schedule.additions); err != nil {
			return nil, nil, nil, err
		}
		variableWindow, err := buildMillerWindowPair(proof.Bs, schedule)
		if err != nil {
			return nil, nil, nil, err
		}
		fixedWindow, err := buildMillerWindowPair(deltaNeg, schedule)
		if err != nil {
			return nil, nil, nil, err
		}
		digits := directfp.MillerDefaultDigits
		switch layout {
		case sp1MillerSplitDigits:
			digits = directfp.MillerSplitDigits
		case sp1MillerAdaptiveDigits:
			digits = directfp.MillerAdaptiveDigits
		case sp1MillerGroupedPairBounds:
			digits = directfp.MillerGroupedPairBounds
		case sp1MillerGroupedStepBounds:
			digits = directfp.MillerGroupedStepBounds
		case sp1MillerPackedNarrowDigits:
			digits = directfp.MillerPackedNarrowDigits
		case sp1MillerPackedFiveByOneDigits:
			digits = directfp.MillerPackedFiveByOneDigits
		}
		link.millerWindow = &sp1MillerWindow{
			variable: variableWindow, fixed: fixedWindow,
			schedule: schedule, digits: digits, unitResidue: layout == sp1MillerUnitResidue,
		}
	}
	variable, err := bindVariableMillerLines(proof.Bs, proof.Ar, link)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := bindMillerProduct("groth16", []bn254.G1Affine{proof.Ar, proof.Krs},
		[]millerLineTable{variable, bn254.PrecomputeLines(deltaNeg)}, &fixed,
		[]string{"proof.A", "proof.Krs"}, link); err != nil {
		return nil, nil, nil, err
	}
	blocks, shared, _ := link.blocksWithFixedWires(link.values, make([]bool, len(link.values)))
	system, err := bqs.NewLinkedSystem(len(shared), blocks)
	return system, link, shared, err
}

func (s *sp1ReleaseStatement) publicStatement() (*bqs.LinkedQuadraticSystem, error) {
	system, _, _, err := s.relation(nil)
	if err != nil {
		return nil, err
	}
	return system.SubstituteProducts(sp1PraxisProductBudget)
}

func (s *sp1ReleaseStatement) packProof(raw []byte) (*bqs.LinkedQuadraticSystem, []byte, error) {
	proof, err := s.verifyOuterProof(raw)
	if err != nil {
		return nil, nil, err
	}
	system, _, shared, err := s.relation(proof)
	if err != nil {
		return nil, nil, err
	}
	assigned, err := system.SubstituteProducts(sp1PraxisProductBudget)
	if err != nil {
		return nil, nil, err
	}
	packed, err := assigned.Pack(shared)
	return assigned, packed, err
}

func sp1PraxisParameters() praxis.BN254Parameters {
	return praxis.BN254Parameters{
		RingDegree: 64, MatrixRows: 7, LeftLegs: 64, RightLegs: 4, QuotientChunks: 11, RemainderChunks: 8,
		ExtensionConstant: *new(fr.Element).SetUint64(5), SearchRange: sp1PraxisSearchRange,
	}
}

func planSP1ReleasePraxis(keyPath, instanceText, proofBKeyText, length string) error {
	payloadBytes, err := praxisPayoutLength(length)
	if err != nil {
		return err
	}
	instance, err := decodeDigest(instanceText)
	if err != nil {
		return err
	}
	proofBKey, err := decodeDigest(proofBKeyText)
	if err != nil {
		return err
	}
	statement, err := loadSP1ReleaseStatement(keyPath, instance, proofBKey)
	if err != nil {
		return err
	}
	public, err := statement.publicStatement()
	if err != nil {
		return err
	}
	statementID, err := public.StatementDigest()
	if err != nil {
		return err
	}
	size, err := praxis.BN254CiphertextSize(sp1PraxisParameters(), public, payloadBytes)
	if err != nil {
		domain, rowPoints := bqs.QuadraticDomainSize(public.Constraints(), public.WitnessBits(), public.CosetSize())
		return fmt.Errorf("SP1 layout with %d coordinates, %d rows, %d row points and domain %d: %w",
			public.WitnessBits(), public.Constraints(), rowPoints, domain, err)
	}
	fmt.Printf("SP1_PRAXIS_PLAN instance=%x proof_b_key_sha256=%x sp1_key_sha256=%s statement_sha256=%x witness_bits=%d payload_bytes=%d projected_ciphertext_bytes=%d within_10_gib=%t necessary_witness_limit=%d within_necessary_100_bit_bound=%t\n",
		instance, proofBKey, sp1Groth16KeySHA, statementID, public.WitnessBits(), payloadBytes, size,
		size <= 10<<30, sp1PraxisWitnessLimit, public.WitnessBits() <= sp1PraxisWitnessLimit)
	return nil
}

func decodeSP1Groth16Proof(raw []byte, keyHash, recursionRoot [32]byte) (groth254.Proof, error) {
	var proof groth254.Proof
	var zero [fr.Bytes]byte
	if len(raw) != sp1ProofBytes || !bytes.Equal(raw[:4], keyHash[:4]) ||
		!bytes.Equal(raw[4:36], zero[:]) || !bytes.Equal(raw[36:68], recursionRoot[:]) ||
		!bytes.Equal(raw[68:sp1ProofHeaderBytes], zero[:]) {
		return proof, errors.New("invalid SP1 outer proof length or registered header")
	}
	points := raw[sp1ProofHeaderBytes:]
	for _, point := range []struct {
		decode   func([]byte) (int, error)
		infinity func() bool
		width    int
	}{
		{proof.Ar.SetBytes, proof.Ar.IsInfinity, bn254.SizeOfG1AffineUncompressed},
		{proof.Bs.SetBytes, proof.Bs.IsInfinity, bn254.SizeOfG2AffineUncompressed},
		{proof.Krs.SetBytes, proof.Krs.IsInfinity, bn254.SizeOfG1AffineUncompressed},
	} {
		width, err := point.decode(points[:point.width])
		if err != nil || width != point.width || point.infinity() {
			return groth254.Proof{}, errors.New("invalid uncompressed point in SP1 outer proof")
		}
		points = points[point.width:]
	}
	return proof, nil
}
