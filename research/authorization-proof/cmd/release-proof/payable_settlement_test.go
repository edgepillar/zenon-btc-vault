package main

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
)

func setPayableWord(raw []byte, offset int, value uint64) {
	binary.BigEndian.PutUint64(raw[offset+24:offset+32], value)
}

func payableJoinedFixture(t *testing.T, nameLength int) payableStateWitness {
	t.Helper()
	witness := payableStateFixture(t)
	capture := &witness.Settlement
	commitment := make([]byte, 499)
	binary.BigEndian.PutUint16(commitment[:2], 1)
	binary.BigEndian.PutUint32(commitment[18:22], 1)
	binary.BigEndian.PutUint64(commitment[22:30], 4)
	binary.BigEndian.PutUint64(commitment[30:38], 7)
	binary.BigEndian.PutUint64(commitment[38:46], 13)
	pre := fixedHex(witness.Contract.PreStateRoot)
	post := fixedHex(witness.Contract.PostStateRoot)
	copy(commitment[46:78], pre)
	copy(commitment[78:110], post)
	binary.BigEndian.PutUint32(commitment[299:303], 2)
	claims := append([]payableStateClaim(nil), witness.Claims...)
	sort.Slice(claims, func(i, j int) bool { return claims[i].Asset < claims[j].Asset })
	for i, claim := range claims {
		target, err := readTarget(claim.TargetBytes, taprootTargetSize)
		if err != nil {
			t.Fatal(err)
		}
		row := commitment[303+i*96 : 399+i*96]
		copy(row[:32], fixedHex(claim.Asset))
		copy(row[56:64], target[68:76])
	}
	capture.Commitment = commitment

	nameWords := (nameLength + 31) / 32
	entry := make([]byte, payableBatchHeadSize+3*32+payableSummaryPadded+32*nameWords)
	summary, proof, err := payableEntryOffsets(len(entry))
	if err != nil {
		t.Fatal(err)
	}
	for offset, value := range map[int]uint64{
		0: 1, 32: 7, 64: 13, 352: payableBatchHeadSize, 384: 137, 416: 167,
		448: uint64(summary), 480: uint64(proof), payableBatchHeadSize: uint64(nameLength), summary: payableSummarySize,
	} {
		setPayableWord(entry, offset, value)
	}
	copy(entry[96:320], commitment[46:270])
	copy(entry[payableBatchHeadSize+32:], bytes.Repeat([]byte{'e'}, nameLength))
	copy(entry[summary+32:], commitment[299:495])
	cursor, anchor := make([]byte, payableCursorSize), make([]byte, payableAnchorSize)
	setPayableWord(cursor, 0, 11)
	setPayableWord(cursor, 32, 5)
	binary.BigEndian.PutUint64(anchor[:8], 5)
	binary.BigEndian.PutUint64(anchor[8:16], 11)
	link := sha3.Sum256([]byte("payable-successor-link"))
	copy(anchor[16:], link[:])

	keys, values := payableSettlementKeys(), [3][]byte{entry, cursor, anchor}
	var paths [3]digest
	leaves := make(map[digest][]byte)
	for i, key := range keys {
		paths[i] = sha3.Sum256(append(fixedHex(settlementPrefix), key...))
		leaves[paths[i]] = values[i]
	}
	tree := makePayablePathFixture(leaves)
	capture.State.Root = fmt.Sprintf("%x", tree[treeDepth][digest{}])
	results := [3]*settlementLeaf{&capture.State.Batch, &capture.State.Cursor, &capture.State.Anchor}
	for i, result := range results {
		*result = settlementLeaf{Key: hex.EncodeToString(keys[i]), TreeKey: settlementPrefix + hex.EncodeToString(keys[i]),
			Value: values[i], Proof: tree.leaf(paths[i], values[i]).Proof}
	}
	capture.Checkpoint = payableCheckpoint{Height: 197, Hash: fmt.Sprintf("%x", sha3.Sum256([]byte("checkpoint"))), StateRoot: capture.State.Root}
	return witness
}

func TestPayableStateJoinedSettlement(t *testing.T) {
	for _, nameLength := range []int{12, 40} {
		witness := payableJoinedFixture(t, nameLength)
		settlement, err := decodePayableSettlement(witness.Settlement)
		if err != nil {
			t.Fatal(err)
		}
		authorization, err := witness.decodeAuthorizationPaths()
		if err != nil {
			t.Fatal(err)
		}
		if err := bindPayableClaims(settlement, authorization); err != nil {
			t.Fatal(err)
		}
		wrongRoots := authorization
		wrongRoots.pre = wrongRoots.post
		if err := bindPayableClaims(settlement, wrongRoots); err == nil {
			t.Fatal("accepted authorization paths from different contract roots")
		}
		shape := &payableJoinedCircuit{Entry: make([]frontend.Variable, len(settlement.paths[0].value))}
		cs, err := compilePath(ecc.BN254, fmt.Sprintf("payable-joined-%d", len(shape.Entry)), shape)
		if err != nil {
			t.Fatal(err)
		}
		solve := func(t *testing.T, assignment *payableJoinedCircuit) error {
			t.Helper()
			witness, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
			if err != nil {
				t.Fatal(err)
			}
			return cs.IsSolved(witness)
		}
		if err := solve(t, payableJoinedAssignment(settlement, authorization)); err != nil {
			t.Fatal(err)
		}
		for name, change := range map[string]func(*payableJoinedCircuit){
			"earlier cutoff":          func(c *payableJoinedCircuit) { c.CutHeight = 196 },
			"wrong cursor":            func(c *payableJoinedCircuit) { c.Cursor[31] = 10 },
			"wrong anchor":            func(c *payableJoinedCircuit) { c.Anchor[15] = 10 },
			"wrong checkpoint root":   func(c *payableJoinedCircuit) { c.StateRoot[0] = 0 },
			"credit from other asset": func(c *payableJoinedCircuit) { c.Claims[0].Asset = c.Claims[1].Asset },
		} {
			t.Run(fmt.Sprintf("%d/%s", len(shape.Entry), name), func(t *testing.T) {
				assignment := payableJoinedAssignment(settlement, authorization)
				change(assignment)
				if err := solve(t, assignment); err == nil {
					t.Fatal("joined circuit accepted a changed settlement binding")
				}
			})
		}
	}
}

func archivedPayableWitness(t *testing.T) payableStateWitness {
	t.Helper()
	directory := os.Getenv("PAYABLE_ACCEPTANCE_DIR")
	if directory == "" {
		t.Skip("source-pinned acceptance archive is unavailable")
	}
	var capture payableSettlementCapture
	acceptance, err := readInput(filepath.Join(directory, "acceptance.json"), 96*1024)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(acceptance, &capture); err != nil {
		t.Fatal(err)
	}
	var native struct {
		Profile  string
		Cut      payableCheckpoint
		CutState map[string]payableSettlementState
	}
	checkpoint, err := readInput(filepath.Join(directory, "native-checkpoint.json"), 256*1024)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(checkpoint, &native); err != nil {
		t.Fatal(err)
	}
	if native.Profile != "payable" || native.Cut.Height != 197 {
		t.Fatal("unexpected archived checkpoint profile")
	}
	capture.Checkpoint = native.Cut
	if len(native.CutState) != 2 {
		t.Fatal("expected state paths from both original nodes")
	}
	for _, label := range []string{"producer", "rpc"} {
		capture.State = native.CutState[label]
		selection, err := decodePayableSettlement(capture)
		if err != nil {
			t.Fatalf("archived payable Settlement evidence at %s: %v", label, err)
		}
		fmt.Printf("PAYABLE_SETTLEMENT_ARCHIVE node=%s entry=%d cursor=%d anchor=%d cut=%d\n",
			label, len(selection.paths[0].value), len(selection.paths[1].value), len(selection.paths[2].value), selection.height)
	}
	var archived struct {
		Schema        int
		ChainID       uint64
		Domain        uint32
		Batch         uint64
		Contract      string
		PreStateRoot  string
		PostStateRoot string
		Claims        []struct {
			payableStateClaim
			Target struct {
				TxID      string
				Vout      uint32
				Sats      uint64
				Recipient string
			}
		}
	}
	raw, err := readInput(filepath.Join(directory, "payable-authorizations.json"), 49_152)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &archived); err != nil {
		t.Fatal(err)
	}
	if archived.Schema != 1 || archived.ChainID != 69 || archived.Domain != 1 || archived.Batch != 4 {
		t.Fatal("unexpected archived authorization profile")
	}
	witness := payableStateWitness{Schema: "payable-release-witness-v1", Settlement: capture}
	witness.Contract.Contract = archived.Contract
	witness.Contract.PreStateRoot = archived.PreStateRoot
	witness.Contract.PostStateRoot = archived.PostStateRoot
	for _, row := range archived.Claims {
		txid, err := decodeDigest(row.Target.TxID)
		if err != nil {
			t.Fatal(err)
		}
		recipient, err := decodeDigest(row.Target.Recipient)
		if err != nil {
			t.Fatal(err)
		}
		target := append(fixedHex(bitcoinGenesis), txid[:]...)
		target = binary.BigEndian.AppendUint32(target, row.Target.Vout)
		target = binary.BigEndian.AppendUint64(target, row.Target.Sats)
		target = append(target, 0, 34, 0x51, 0x20)
		claim := row.payableStateClaim
		claim.TargetBytes = hex.EncodeToString(append(target, recipient[:]...))
		witness.Claims = append(witness.Claims, claim)
	}
	return witness
}

func archivedPayablePaths(t *testing.T) []membership {
	t.Helper()
	selection, err := payableProofBInputs(archivedPayableWitness(t))
	if err != nil {
		t.Fatal(err)
	}
	return append(selection.settlement.paths[:], selection.authorization.paths[:]...)
}

func TestPayableStateAcceptedSettlementArchive(t *testing.T) {
	paths := archivedPayablePaths(t)
	if len(paths) != 13 {
		t.Fatal("expected all 13 Settlement and authorization paths")
	}
	seen := make(map[payableSegmentStatement]struct{})
	empty, omitted := 0, 0
	for _, path := range paths {
		omitted += leadingEmptySegments(path, segmentDepth)
		for start := 0; start < treeDepth; start += segmentDepth {
			statement := segmentStatement(path, start, segmentDepth)
			if statement.empty() {
				empty++
			}
			seen[statement] = struct{}{}
		}
	}
	segments := len(paths) * segmentsPerPath
	if empty == 0 || omitted == 0 || len(seen) >= segments {
		t.Fatal("expected reusable segments in the archived paths")
	}
	fmt.Printf("PAYABLE_SEGMENT_ARCHIVE paths=%d segments=%d empty=%d unique=%d reused=%d omitted_empty=%d slots=%d\n",
		len(paths), segments, empty, len(seen), segments-len(seen), omitted, segments-omitted)
}

func TestPayableStateArchivedGroupProof(t *testing.T) {
	if os.Getenv("PAYABLE_PROVE_SEGMENT_GROUP") != "true" {
		t.Skip("recursive proof qualification is selected separately")
	}
	paths := archivedPayablePaths(t)
	firstAbsence := 3 + 3
	group := []membership{paths[firstAbsence], paths[firstAbsence+payableClaimPaths]}
	for _, path := range group {
		if path.nodes[0] != (digest{}) || path.nodes[treeDepth] == (digest{}) {
			t.Fatal("expected a real, nonempty pre-state root for each absence proof")
		}
		if leadingEmptySegments(path, segmentDepth) != segmentsPerPath-1 {
			t.Fatal("expected the archived absence path to have one remaining segment")
		}
	}
	proofs, err := provePayablePathGroups([][]membership{group}, segmentDepth, setupPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(proofs) != 1 {
		t.Fatal("expected a verified recursive path group")
	}
	fmt.Printf("PAYABLE_PATH_GROUP_VERIFIED paths=%d digest=%x\n", len(group), pathSetInstance(payableGroupDomain, group))
}
