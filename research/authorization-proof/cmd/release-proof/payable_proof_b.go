package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"runtime/debug"

	"github.com/consensys/gnark-crypto/ecc"
	bn254 "github.com/consensys/gnark/backend/groth16/bn254"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/emulated/sw_bw6761"
	"github.com/consensys/gnark/std/math/emulated"
	stdgroth16 "github.com/consensys/gnark/std/recursion/groth16"
	"github.com/consensys/gnark/std/signature/eddsa"
)

const (
	payableProofBSchema = "zenon-btc-vault/payable-devnet-release-proof-bn254-v1"
	payableProofAGuest  = "0x00c06ba6d395193064d37dc4532633650cea85727adc972bf767575b88ee87da"
	payableProofAKey    = "b3e14fe98042c3ff6f219172965bddd8dda586c556adac9b4acbd285e13d3cdb"
	payableProofBPaths  = payableSettlementPaths + payableClaimCount*payableClaimPaths
	payableGroupCount   = 1
)

var payableGroupSizes = [payableGroupCount]int{payableProofBPaths}

type payableProofBCase struct {
	settlement    payableSettlementSelection
	authorization payableStateSelection
	registration  payableReleaseRegistration
	checkpoint    checkpoint
}

type payableProofBCircuit struct {
	Instance      [2]frontend.Variable `gnark:",public"`
	Height        [8]frontend.Variable
	Checkpoint    [32]frontend.Variable
	Root          [32]frontend.Variable
	Entry         []frontend.Variable
	Cursor        [payableCursorSize]frontend.Variable
	Anchor        [payableAnchorSize]frontend.Variable
	Commitment    [499]frontend.Variable
	Contract      [32]frontend.Variable
	FundingHeight [8]frontend.Variable
	FundingBlock  [32]frontend.Variable
	RefundHeight  [8]frontend.Variable
	Claims        [payableClaimCount]payableRegisteredClaimCircuit
	Inputs        [payableClaimCount][8]frontend.Variable
	Signers       [quorumSize]frontend.Variable
	Signatures    [quorumSize]eddsa.Signature
	GroupProofs   [payableGroupCount]pathsProof
	GroupKeys     [payableGroupCount]pathsKey `gnark:"-"`
	Roster        [rosterSize]eddsa.PublicKey `gnark:"-"`
	RosterDigest  digest                      `gnark:"-"`
}

func (c *payableProofBCircuit) Define(api frontend.API) error {
	s, err := newSMT(api)
	if err != nil {
		return err
	}
	height, hash, root := s.bytes(c.Height[:]), s.bytes(c.Checkpoint[:]), s.bytes(c.Root[:])
	if _, err := assertCheckpoint(s, height, hash, root, c.Roster, c.Signers, c.Signatures); err != nil {
		return err
	}
	joined := payableJoinedCircuit{CutHeight: s.unsigned(height), Entry: c.Entry, Cursor: c.Cursor,
		Anchor: c.Anchor, Commitment: c.Commitment, Contract: c.Contract}
	for i, claim := range c.Claims {
		joined.Claims[i] = payableStateClaimCircuit{Asset: claim.Asset, Owner: claim.Owner, Target: claim.Target, Input: c.Inputs[i]}
	}
	paths, err := joined.joinedPaths(s, root)
	if err != nil {
		return err
	}
	if err := c.verifyPathGroups(s, paths); err != nil {
		return err
	}
	registration := payableRegistrationCircuit{Contract: c.Contract, FundingHeight: c.FundingHeight,
		FundingBlock: c.FundingBlock, RefundHeight: c.RefundHeight, Claims: c.Claims, RosterDigest: c.RosterDigest}
	s.bind(registration.hash(s), c.Instance)
	return nil
}

func (c *payableProofBCircuit) verifyPathGroups(s smtCircuit, paths []pathDigests) error {
	field, err := emulated.NewField[sw_bw6761.ScalarField](s.api)
	if err != nil {
		return err
	}
	verifier, err := stdgroth16.NewVerifier[sw_bw6761.ScalarField, sw_bw6761.G1Affine, sw_bw6761.G2Affine, sw_bw6761.GTEl](s.api)
	if err != nil {
		return err
	}
	for i, size := range payableGroupSizes {
		digest := s.limbs(hashPathSet(s, payableGroupDomain, paths[:size]))
		witness := stdgroth16.Witness[sw_bw6761.ScalarField]{
			Public: []emulated.Element[sw_bw6761.ScalarField]{
				*field.FromBits(s.api.ToBinary(digest[0], 128)...),
				*field.FromBits(s.api.ToBinary(digest[1], 128)...),
			},
		}
		if err := verifier.AssertProof(c.GroupKeys[i], c.GroupProofs[i], witness, stdgroth16.WithSubgroupCheck()); err != nil {
			return err
		}
		paths = paths[size:]
	}
	return nil
}

func payableProofBInputs(witness payableStateWitness) (payableProofBCase, error) {
	var selection payableProofBCase
	var err error
	selection.settlement, err = decodePayableSettlement(witness.Settlement)
	if err != nil {
		return selection, err
	}
	selection.authorization, err = witness.decodeAuthorizationPaths()
	if err != nil {
		return selection, err
	}
	if err := bindPayableClaims(selection.settlement, selection.authorization); err != nil {
		return selection, err
	}
	hash, err := decodeDigest(witness.Settlement.Checkpoint.Hash)
	if err != nil || hash == (digest{}) {
		return selection, errors.New("expected the accepted payable checkpoint hash")
	}
	selection.checkpoint = checkpoint{height: selection.settlement.height, hash: hash, root: selection.settlement.root}
	return selection, nil
}

// The witness digest is selected from the independent payable release witness
// replay. Proof A verification and native finality evidence enter through that
// replay. This circuit uses the explicit devnet test checkpoint roster.
func loadPayableProofB(raw []byte, registration payableReleaseRegistration) (payableProofBCase, error) {
	var witness payableStateWitness
	if err := json.Unmarshal(raw, &witness); err != nil {
		return payableProofBCase{}, errors.New("invalid payable release witness")
	}
	selection, err := payableProofBInputs(witness)
	if err != nil {
		return selection, err
	}
	var binding struct {
		Contract struct{ Module string }
		Bitcoin  struct {
			Genesis       string
			FundingBlock  string
			FundingHeight uint64
			RefundHeight  uint64
		}
		Claims []struct {
			SignedBytesSha256 string
			SignedChildSha256 string
		}
		Submission struct{ Journal, GuestKey, ProofSha256 string }
		ProofA     struct{ Schema, Version, Journal, GuestKey, VerificationKeySha256, Proof string }
	}
	if err := json.Unmarshal(raw, &binding); err != nil {
		return selection, errors.New("invalid payable registration binding")
	}
	if selection.authorization.contract != registration.contract || binding.Contract.Module != payableModuleHex ||
		binding.Bitcoin.Genesis != bitcoinGenesis || binding.Bitcoin.FundingHeight != registration.fundingHeight ||
		binding.Bitcoin.FundingBlock != fmt.Sprintf("%x", registration.fundingBlock) || binding.Bitcoin.RefundHeight != registration.refundHeight ||
		len(binding.Claims) != payableClaimCount {
		return selection, errors.New("the accepted evidence differs from the payable registration")
	}
	for i, claim := range selection.authorization.claims {
		expected := registration.claims[i]
		if claim.asset != expected.asset || claim.owner != expected.owner || !bytes.Equal(claim.target, expected.target) ||
			binding.Claims[i].SignedBytesSha256 != fmt.Sprintf("%x", expected.parent) ||
			binding.Claims[i].SignedChildSha256 != fmt.Sprintf("%x", expected.child) {
			return selection, errors.New("a payable proof claim differs from its registered package")
		}
	}
	proof := binding.ProofA
	proofBytes, err := hex.DecodeString(proof.Proof)
	if _, digestErr := decodeDigest(proof.Journal); digestErr != nil || err != nil || len(proofBytes) != 256 ||
		proof.Schema != "zeno-settlement-r4-groth16-v1" || proof.Version != "v2.0.0" || proof.Journal != binding.Submission.Journal ||
		proof.GuestKey != payableProofAGuest || proof.GuestKey != binding.Submission.GuestKey ||
		proof.VerificationKeySha256 != payableProofAKey || shaHex(proofBytes) != binding.Submission.ProofSha256 {
		return selection, errors.New("the payable witness differs from its accepted Proof A")
	}
	selection.registration = registration
	return selection, nil
}

func payableProofBShape(entrySize int, groups []provenPaths, roster authorityRoster) *payableProofBCircuit {
	shape := &payableProofBCircuit{Entry: make([]frontend.Variable, entrySize), Roster: roster.keys, RosterDigest: roster.digest}
	for i, group := range groups {
		shape.GroupKeys[i], shape.GroupProofs[i] = group.key, group.placeholder
	}
	return shape
}

func payableProofBAssignment(c payableProofBCase, groups []provenPaths, roster authorityRoster) (*payableProofBCircuit, error) {
	settled := payableJoinedAssignment(c.settlement, c.authorization)
	registered := payableRegistrationAssignment(c.registration, roster.digest)
	w := &payableProofBCircuit{Instance: registered.Instance, Root: settled.Root, Entry: settled.Entry,
		Cursor: settled.Cursor, Anchor: settled.Anchor, Commitment: settled.Commitment, Contract: registered.Contract,
		FundingHeight: registered.FundingHeight, FundingBlock: registered.FundingBlock, RefundHeight: registered.RefundHeight,
		Claims: registered.Claims}
	assignBytes(w.Height[:], binary.BigEndian.AppendUint64(nil, c.checkpoint.height))
	assignBytes(w.Checkpoint[:], c.checkpoint.hash[:])
	for i, group := range groups {
		w.GroupProofs[i] = group.proof
	}
	for i, claim := range settled.Claims {
		w.Inputs[i] = claim.Input
	}
	signers := [quorumSize]int{0, 2}
	for i, index := range signers {
		w.Signers[i] = index
	}
	var err error
	w.Signatures, err = roster.sign(c.checkpoint, signers)
	return w, err
}

func createPayableProofB(c payableProofBCase, roster authorityRoster, keys releaseKeySource) (releaseBundle, error) {
	var bundle releaseBundle
	paths := append(c.settlement.paths[:], c.authorization.paths[:]...)
	groups := make([][]membership, len(payableGroupSizes))
	for i, size := range payableGroupSizes {
		groups[i], paths = paths[:size], paths[size:]
	}
	proofs, err := provePayablePathGroups(groups, payableSegmentDepth, keys)
	if err != nil {
		return bundle, err
	}
	debug.FreeOSMemory()
	shape := payableProofBShape(len(c.settlement.paths[0].value), proofs, roster)
	cs, err := compilePath(ecc.BN254, "payable-proof-b", shape)
	if err != nil {
		return bundle, err
	}
	assignment, err := payableProofBAssignment(c, proofs, roster)
	if err != nil {
		return bundle, err
	}
	pk, vk, err := keys("payable-proof-b", cs)
	if err != nil {
		return bundle, err
	}
	proof, err := proveAndVerify(ecc.BN254, ecc.UNKNOWN, "payable-proof-b", cs, pk, vk, assignment)
	if err != nil {
		return bundle, err
	}
	changed := c.registration
	changed.claims[1].child[0] ^= 1
	if verifyPublic(proof, vk, payableRegisteredInstance(changed, roster.digest)) == nil {
		return bundle, errors.New("the payable proof verified for a different signed package")
	}
	var keyBytes, proofBytes bytes.Buffer
	if _, err := vk.WriteTo(&keyBytes); err != nil {
		return bundle, err
	}
	if _, err := proof.WriteTo(&proofBytes); err != nil {
		return bundle, err
	}
	instance := fmt.Sprintf("%x", payableRegisteredInstance(c.registration, roster.digest))
	bundle = releaseBundle{Schema: payableProofBSchema, Instance: instance, VerifyingKey: keyBytes.Bytes(), Proof: proofBytes.Bytes()}
	if err := verifyPayableProofB(bundle, instance, shaHex(bundle.VerifyingKey)); err != nil {
		return bundle, err
	}
	fmt.Printf("PAYABLE_PROOF_B_VERIFIED paths=%d groups=%d cutoff=%d proof_bytes=%d key_bytes=%d commitments=%d\n",
		payableProofBPaths, payableGroupCount, c.checkpoint.height, proofBytes.Len(), keyBytes.Len(),
		len(proof.(*bn254.Proof).Commitments))
	return bundle, nil
}

func verifyPayableProofB(bundle releaseBundle, expected, keySHA256 string) error {
	certificate, err := decodeBundleForSchema(bundle, payableProofBSchema, expected, keySHA256)
	if err != nil {
		return err
	}
	return verifyPublic(&certificate.proof, &certificate.key, certificate.instance)
}

func writePayableProofB(witness, witnessSHA, auth, authSHA, bitcoin, bitcoinSHA, expected, output string) error {
	authBytes, err := readPinned(auth, authSHA, 49_152)
	if err != nil {
		return err
	}
	bitcoinBytes, err := readPinned(bitcoin, bitcoinSHA, 8192)
	if err != nil {
		return err
	}
	registration, err := decodePayableRegistration(authBytes, bitcoinBytes)
	if err != nil {
		return err
	}
	roster, err := testAuthorityRoster()
	if err != nil {
		return err
	}
	if expected != fmt.Sprintf("%x", payableRegisteredInstance(registration, roster.digest)) {
		return errors.New("the input differs from the pre-registered payable instance")
	}
	raw, err := readPinned(witness, witnessSHA, 128*1024)
	if err != nil {
		return err
	}
	c, err := loadPayableProofB(raw, registration)
	if err != nil {
		return err
	}
	bundle, err := createPayableProofB(c, roster, setupPath)
	if err != nil {
		return err
	}
	return writeReleaseBundle(bundle, output)
}

func readPayableProofBBundle(path, bundleSHA string) (releaseBundle, error) {
	var bundle releaseBundle
	raw, err := readPinned(path, bundleSHA, 8192)
	if err != nil {
		return bundle, err
	}
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return bundle, errors.New("invalid payable Proof B bundle")
	}
	return bundle, nil
}

func readPayableProofB(path, bundleSHA, keySHA, expected string) error {
	bundle, err := readPayableProofBBundle(path, bundleSHA)
	if err != nil {
		return err
	}
	if err := verifyPayableProofB(bundle, expected, keySHA); err != nil {
		return err
	}
	fmt.Printf("PAYABLE_PROOF_B_INSTANCE_VERIFIED instance=%s bundle_sha256=%s\n", expected, bundleSHA)
	return nil
}
