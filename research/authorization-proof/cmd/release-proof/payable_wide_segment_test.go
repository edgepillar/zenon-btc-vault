package main

import (
	"fmt"
	"os"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
)

func TestPayableWideArchivedSegments(t *testing.T) {
	paths := archivedPayablePaths(t)
	for _, depth := range []int{segmentDepth, payableSegmentDepth} {
		offset, slots := 0, 0
		for group, size := range payableGroupSizes {
			groupSlots := 0
			for _, path := range paths[offset : offset+size] {
				groupSlots += treeDepth/depth - leadingEmptySegments(path, depth)
			}
			fmt.Printf("PAYABLE_GROUP_DEPTH depth=%d group=%d paths=%d slots=%d\n", depth, group, size, groupSlots)
			offset += size
			slots += groupSlots
		}
		fmt.Printf("PAYABLE_SEGMENT_DEPTH depth=%d paths=%d slots=%d\n", depth, offset, slots)
	}
	cs, err := compilePath(ecc.BLS12_377, "payable-wide-archived-segment", &widePayableSegmentCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	solve := func(assignment frontend.Circuit) error {
		witness, err := frontend.NewWitness(assignment, ecc.BLS12_377.ScalarField())
		if err != nil {
			return err
		}
		return cs.IsSolved(witness)
	}
	const highBit = uint64(1) << (payableSegmentDepth - 1)
	const finalSegment = treeDepth - payableSegmentDepth
	var checkedHighBit bool
	for i, path := range paths {
		statement := segmentStatement(path, finalSegment, payableSegmentDepth)
		assignment := payableSegmentAssignment(path, finalSegment, payableSegmentDepth, statement)
		if err := solve(assignment); err != nil {
			t.Fatalf("path %d: %v", i, err)
		}
		if !checkedHighBit && statement.route&highBit != 0 && !statement.empty() {
			changed := *assignment.(*widePayableSegmentCircuit)
			changed.Route = statement.route ^ highBit
			if err := solve(&changed); err == nil {
				t.Fatal("accepted a changed high route bit")
			}
			checkedHighBit = true
		}
	}
	if !checkedHighBit {
		t.Fatal("the archive did not exercise the high bit of a nonempty segment")
	}
	fmt.Printf("PAYABLE_WIDE_ARCHIVED_SEGMENTS_VERIFIED paths=%d depth=%d refused_high_bit_change=true\n",
		len(paths), payableSegmentDepth)
}

func TestPayableWideArchivedGroup(t *testing.T) {
	if os.Getenv("PAYABLE_PROVE_WIDE_GROUP") != "true" {
		t.Skip("wide recursive proof qualification is selected separately")
	}
	path := archivedPayablePaths(t)[:1]
	proofs, err := provePayablePathGroups([][]membership{path}, payableSegmentDepth, setupPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(proofs) != 1 {
		t.Fatal("expected one independently verified path proof")
	}
	fmt.Printf("PAYABLE_WIDE_ARCHIVED_GROUP_VERIFIED paths=1 depth=%d digest=%x\n",
		payableSegmentDepth, pathSetInstance(payableGroupDomain, path))
}
