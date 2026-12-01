package main

import (
	"fmt"
	"math/big"
	"math/bits"
	"slices"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/fft"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

type linkedQAP interface {
	WitnessBits() int
	Constraints() int
	CosetSize() int
	EvaluateWitness([]byte, fr.Element) (bqs.QAPEvaluation, error)
	EvaluateFactors(fr.Element, func(int, fr.Element, fr.Element) error) error
	BuildRowPolynomials([]byte) (bqs.QAPRowPolynomials, error)
	BuildKeyQuotient([]byte, int) (fr.Vector, error)
}

func checkLinkedQAPPoint(t *testing.T, system linkedQAP, packed []byte) bqs.QAPEvaluation {
	t.Helper()
	point := new(fr.Element).SetUint64(5)
	started := time.Now()
	direct, err := system.EvaluateWitness(packed, *point)
	if err != nil {
		t.Fatal(err)
	}
	directTime := time.Since(started)
	started = time.Now()
	var left, right fr.Element
	seen := 0
	err = system.EvaluateFactors(*point, func(i int, a, b fr.Element) error {
		if i != seen {
			return fmt.Errorf("expected factor coordinate %d, got %d", seen, i)
		}
		seen++
		if i == 0 || (i <= system.WitnessBits() && (packed[(i-1)/8]>>((i-1)%8))&1 != 0) {
			left.Add(&left, &a)
			right.Add(&right, &b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	factorsTime := time.Since(started)
	domain, constraintPoints := bqs.QuadraticDomainSize(system.Constraints(), system.WitnessBits(), system.CosetSize())
	if seen != domain-constraintPoints-1 || left != direct.A || right != direct.B {
		t.Fatal("the linked QAP factors differ from the direct witness evaluations")
	}
	started = time.Now()
	rowPolynomials, err := system.BuildRowPolynomials(packed)
	if err != nil {
		t.Fatal(err)
	}
	rowTime := time.Since(started)
	if len(rowPolynomials.Remainder) != constraintPoints || evalQAPPolynomial(rowPolynomials.Remainder, point) != direct.Remainder {
		t.Fatal("the linked QAP remainder differs from its direct evaluation")
	}
	one := fr.One()
	rho := linkedQAPRho(t, domain, constraintPoints)
	var za, zr, scale, atRho, scratch fr.Element
	za.Exp(*point, big.NewInt(int64(domain))).Sub(&za, &one)
	zr.Exp(*point, big.NewInt(int64(constraintPoints))).Sub(&zr, &one)
	scale.Div(&za, &zr)
	scratch.SetUint64(uint64(domain)).Mul(&scratch, atRho.Sub(point, &rho))
	atRho.Mul(&za, &rho).Div(&atRho, &scratch)
	difference := evalQAPPolynomial(rowPolynomials.Difference, point)
	difference.Mul(&difference, &scale).Add(&difference, &atRho).Sub(&difference, &one)
	if !scratch.Sub(&direct.A, &direct.B).Equal(&difference) {
		t.Fatal("the row polynomial does not reconstruct the full factor difference")
	}
	t.Logf("LINKED_QAP_EVALUATION coset=%d domain=%d row_points=%d factor_coordinates=%d evaluation_point=5 direct_ms=%d factors_ms=%d row_polynomials_ms=%d matched=true",
		system.CosetSize(), domain, constraintPoints, seen, directTime.Milliseconds(), factorsTime.Milliseconds(), rowTime.Milliseconds())
	return direct
}

func linkedQAPRho(t *testing.T, domain, constraintPoints int) (rho fr.Element) {
	t.Helper()
	root, err := fft.Generator(uint64(domain))
	if err != nil {
		t.Fatal(err)
	}
	exponent := bits.Reverse64(uint64(constraintPoints+1)) >> (64 - bits.Len(uint(domain-1)))
	rho.Exp(root, new(big.Int).SetUint64(exponent))
	return rho
}

func checkFullLinkedKeyQuotient(t *testing.T, system linkedQAP, packed []byte, direct bqs.QAPEvaluation) {
	t.Helper()
	domain, constraintPoints := bqs.QuadraticDomainSize(system.Constraints(), system.WitnessBits(), system.CosetSize())
	started := time.Now()
	key, err := system.BuildKeyQuotient(packed, 1<<28)
	if err != nil {
		t.Fatal(err)
	}
	interpolationTime := time.Since(started)
	point := new(fr.Element).SetUint64(5)
	value := evalQAPPolynomial(key, point)
	rho := linkedQAPRho(t, domain, constraintPoints)
	var other, inverseSize, otherConstant fr.Element
	inverseSize.SetUint64(uint64(domain)).Inverse(&inverseSize)
	otherConstant.Mul(&rho, &inverseSize)
	other.Sub(point, &rho).Mul(&other, &value).Add(&other, &otherConstant)
	if len(key) != domain || value != direct.KeyQuotient || other != direct.OtherQuotient {
		t.Fatal("the full linked quotient coefficients differ from the direct evaluations")
	}
	t.Logf("LINKED_QAP_KEY_QUOTIENT coset=%d domain=%d coefficient_slots=%d row_points=%d interpolation_ms=%d evaluation_point=5 matched=true",
		system.CosetSize(), domain, len(key), constraintPoints, interpolationTime.Milliseconds())
}

func TestLinkedQAPEvaluation(t *testing.T) {
	source := compileDirectRelation(t, "linked-qap-test", &setupTestCircuit{}).(*bn254cs.R1CS)
	input, output := *new(fr.Element).SetUint64(7), *new(fr.Element).SetUint64(49)
	blocks := []bqs.LinkedBlock{{
		Source: source,
		Inputs: []bqs.LinkedInput{{Shared: -1, Fixed: output}, {Shared: 0}},
	}}
	system, err := bqs.NewLinkedSystem(1, blocks)
	if err != nil {
		t.Fatal(err)
	}
	packed, err := system.Pack(fr.Vector{input})
	if err != nil {
		t.Fatal(err)
	}
	direct := checkLinkedQAPPoint(t, system, packed)
	witness, err := frontend.NewWitness(&setupTestCircuit{Input: input, Result: output}, fr.Modulus())
	if err != nil {
		t.Fatal(err)
	}
	solved, err := source.Solve(witness)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := bqs.NewRowMeasurement(source, []fr.Element{fr.One(), output})
	if err != nil {
		t.Fatal(err)
	}
	flatWitness, err := rows.Pack(solved.(*bn254cs.R1CSSolution).W)
	if err != nil {
		t.Fatal(err)
	}
	qap := qualifyRankOneQAP(t, rows, flatWitness)
	point := new(fr.Element).SetUint64(5)
	want := bqs.QAPEvaluation{
		A: evalQAPPolynomial(qap.A, point), B: evalQAPPolynomial(qap.B, point), Remainder: evalQAPPolynomial(qap.Remainder, point),
		KeyQuotient: evalQAPPolynomial(qap.KeyQuotient, point), OtherQuotient: evalQAPPolynomial(qap.OtherQuotient, point),
	}
	if direct != want {
		t.Fatal("the linked point evaluations differ from dense QAP interpolation")
	}
	key, err := system.BuildKeyQuotient(packed, len(qap.A))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(key, qap.KeyQuotient) {
		t.Fatal("the single-vector quotient differs from the dense quotient coefficients")
	}
	quadratic, err := system.SubstituteProducts(2)
	if err != nil {
		t.Fatal(err)
	}
	checkLinkedStatementDigest(t, quadratic, blocks)
	if _, err := quadratic.EvaluateUnpaddedDomain(fr.One()); err != bqs.ErrInterpolationPoint {
		t.Fatalf("the BN254 domain did not reject a subgroup point: %v", err)
	}
	unpaddedKey := buildUnpaddedLinkedKeyQuotient(t, quadratic, packed)
	opening, err := quadratic.BuildUnpaddedOpeningQAP(packed, len(qap.A))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(opening.Coefficients, unpaddedKey[:len(unpaddedKey)-1]) || !slices.Equal(opening.Remainder, qap.Remainder) {
		t.Fatal("the opening coefficient streams differ from independent interpolation")
	}
	other := make(fr.Vector, len(opening.Coefficients)+1)
	for i := range other {
		other[i] = opening.OtherQuotientCoefficient(i)
	}
	for _, value := range []uint64{5, 7} {
		point := *new(fr.Element).SetUint64(value)
		got := checkUnpaddedLinkedQAP(t, quadratic, packed, point)
		want, wantDomain := evaluateUnpaddedDirect(t, qap, quadratic.WitnessBits(), point)
		if got != want || evalQAPPolynomial(unpaddedKey, &point) != want.KeyQuotient {
			t.Fatalf("the unpadded QAP differs from independent interpolation at %d", value)
		}
		if evalQAPPolynomial(other, &point) != want.OtherQuotient {
			t.Fatalf("the opening non-key quotient differs from independent interpolation at %d", value)
		}
		gotDomain, err := quadratic.EvaluateUnpaddedDomain(point)
		if err != nil || gotDomain != wantDomain {
			t.Fatalf("the BN254 public basis differs from direct interpolation at %d: %v", value, err)
		}
	}
}

func checkLinkedStatementDigest(t *testing.T, system *bqs.LinkedQuadraticSystem, blocks []bqs.LinkedBlock) {
	t.Helper()
	digest, err := system.StatementDigest()
	if err != nil {
		t.Fatal(err)
	}
	digestFor := func() [32]byte {
		t.Helper()
		linked, err := bqs.NewLinkedSystem(1, blocks)
		if err != nil {
			t.Fatal(err)
		}
		quadratic, err := linked.SubstituteProducts(2)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := quadratic.StatementDigest()
		if err != nil {
			t.Fatal(err)
		}
		return digest
	}
	if digestFor() != digest {
		t.Fatal("reconstructing the BN254 statement changed its digest")
	}
	blocks[0].Inputs[0].Fixed.SetUint64(64)
	if digestFor() == digest {
		t.Fatal("changing a fixed public input left the BN254 statement digest unchanged")
	}
}

func buildUnpaddedLinkedKeyQuotient(t *testing.T, system *bqs.LinkedQuadraticSystem, packed []byte) fr.Vector {
	t.Helper()
	domain, rows := bqs.QuadraticDomainSize(system.Constraints(), system.WitnessBits(), system.CosetSize())
	started := time.Now()
	key, err := system.BuildUnpaddedKeyQuotient(packed, 1<<28)
	if err != nil {
		t.Fatal(err)
	}
	if len(key) != rows+system.WitnessBits()+2 {
		t.Fatal("the unpadded key quotient has an unexpected coefficient count")
	}
	t.Logf("LINKED_QAP_UNPADDED_KEY coset=%d ambient_domain=%d coefficient_slots=%d row_points=%d interpolation_ms=%d",
		system.CosetSize(), domain, len(key), rows, time.Since(started).Milliseconds())
	return key
}

func checkUnpaddedLinkedQAP(t *testing.T, system *bqs.LinkedQuadraticSystem, packed []byte, point fr.Element) bqs.QAPEvaluation {
	t.Helper()
	started := time.Now()
	direct, err := system.EvaluateUnpaddedWitness(packed, point)
	if err != nil {
		t.Fatal(err)
	}
	directTime := time.Since(started)
	started = time.Now()
	var left, right fr.Element
	seen := 0
	err = system.EvaluateUnpaddedFactors(point, func(i int, a, b fr.Element) error {
		if i != seen || i > system.WitnessBits() {
			return fmt.Errorf("unexpected unpadded factor coordinate %d", i)
		}
		seen++
		if i == 0 || (packed[(i-1)/8]>>((i-1)%8))&1 != 0 {
			left.Add(&left, &a)
			right.Add(&right, &b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen != system.WitnessBits()+1 || left != direct.A || right != direct.B {
		t.Fatal("the unpadded factors differ from direct evaluation")
	}
	domain, rows := bqs.QuadraticDomainSize(system.Constraints(), system.WitnessBits(), system.CosetSize())
	t.Logf("LINKED_QAP_UNPADDED coset=%d ambient_domain=%d selected_points=%d row_points=%d factor_coordinates=%d direct_ms=%d factors_ms=%d matched=true",
		system.CosetSize(), domain, rows+seen+1, rows, seen, directTime.Milliseconds(), time.Since(started).Milliseconds())
	return direct
}

// evaluateUnpaddedDirect interpolates the selected nodes independently of
// the streaming cursor. The row-left samples use the selected non-row roots.
func evaluateUnpaddedDirect(t *testing.T, padded *bqs.RankOneQAP, witnessBits int, point fr.Element) (bqs.QAPEvaluation, bqs.DomainEvaluation) {
	t.Helper()
	rows, domain := len(padded.Remainder), len(padded.A)
	generator, err := fft.Generator(uint64(domain))
	if err != nil {
		t.Fatal(err)
	}
	roots := make(fr.Vector, rows+witnessBits+2)
	width := bits.Len(uint(domain - 1))
	vanishing, rowVanishing, inverseScale := fr.One(), fr.One(), fr.One()
	inverseScale.SetUint64(uint64(domain / rows)).Inverse(&inverseScale)
	for i := range roots {
		exponent := bits.Reverse64(uint64(i)) >> (64 - width)
		roots[i].Exp(generator, new(big.Int).SetUint64(exponent))
		var gap fr.Element
		vanishing.Mul(&vanishing, gap.Sub(&point, &roots[i]))
		if i < rows {
			rowVanishing.Mul(&rowVanishing, &gap)
		}
	}
	var atRho fr.Element
	var result bqs.QAPEvaluation
	for i, root := range roots {
		left, right := evalQAPPolynomial(padded.A, &root), evalQAPPolynomial(padded.B, &root)
		var denominator, gap, weight fr.Element
		denominator.Sub(&point, &root)
		for j := range roots {
			if i != j {
				denominator.Mul(&denominator, gap.Sub(&root, &roots[j]))
			}
		}
		weight.Div(&vanishing, &denominator)
		if i < rows {
			left.Mul(&left, &inverseScale)
			for j := rows; j < len(roots); j++ {
				left.Mul(&left, gap.Sub(&root, &roots[j]))
			}
		}
		result.A.Add(&result.A, left.Mul(&left, &weight))
		result.B.Add(&result.B, right.Mul(&right, &weight))
		if i == rows+1 {
			atRho = weight
		}
	}
	result.Remainder = evalQAPPolynomial(padded.Remainder, &point)
	public := bqs.DomainEvaluation{KeyVanishing: vanishing, RhoBasis: atRho}
	var numerator, scratch fr.Element
	public.RemainderVanishing.Div(&vanishing, &rowVanishing)
	public.OtherVanishing.Div(&vanishing, scratch.Sub(&point, &roots[rows+1]))
	scratch.Mul(&public.RemainderVanishing, &result.Remainder)
	numerator.Mul(&result.A, &result.B).Sub(&numerator, &scratch)
	result.KeyQuotient.Sub(&numerator, &atRho).Div(&result.KeyQuotient, &vanishing)
	result.OtherQuotient.Mul(&numerator, scratch.Sub(&point, &roots[rows+1])).Div(&result.OtherQuotient, &vanishing)
	return result, public
}

func checkRetainedG1QAP(t *testing.T, rows *bqs.RowMeasurement, assignment fr.Vector) {
	t.Helper()
	narrowed, err := rows.WithDerivedBooleanWidths()
	if err != nil {
		t.Fatal(err)
	}
	narrowed, err = narrowed.WithPackedWordAliases()
	if err != nil {
		t.Fatal(err)
	}
	packed, err := narrowed.Pack(assignment)
	if err != nil {
		t.Fatal(err)
	}
	qap := qualifyRankOneQAP(t, narrowed, packed)
	t.Logf("DIRECT_G1_QAP input_bits=%d padded_bits=%d padded_rows=%d domain=%d changed_coordinate=rejected",
		narrowed.WitnessBits(), len(qap.A)-len(qap.Remainder)-2, len(qap.Remainder)/2, len(qap.A))
}

func qualifyRankOneQAP(t *testing.T, rows *bqs.RowMeasurement, packed []byte) *bqs.RankOneQAP {
	t.Helper()
	qap, err := rows.BuildRankOneQAP(packed)
	if err != nil {
		t.Fatal(err)
	}
	for _, evaluation := range []uint64{5, 7} {
		checkQAPIdentities(t, qap, evaluation)
		checkFactorEvaluations(t, rows, qap, packed, evaluation)
	}
	packed[0] ^= 1
	_, err = rows.BuildRankOneQAP(packed)
	packed[0] ^= 1
	if err == nil {
		t.Fatal("QAP accepted a changed witness bit")
	}
	return qap
}

func checkFactorEvaluations(t *testing.T, rows *bqs.RowMeasurement, q *bqs.RankOneQAP, packed []byte, evaluation uint64) {
	t.Helper()
	point := new(fr.Element).SetUint64(evaluation)
	var left, right fr.Element
	seen := 0
	err := rows.EvaluateRankOneFactors(*point, func(i int, a, b fr.Element) error {
		if i != seen {
			t.Fatalf("expected QAP factor coordinate %d, got %d", seen, i)
		}
		seen++
		if i == 0 || (i <= rows.WitnessBits() && (packed[(i-1)/8]>>((i-1)%8))&1 != 0) {
			left.Add(&left, &a)
			right.Add(&right, &b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen != len(q.A)-len(q.Remainder)-1 || left != evalQAPPolynomial(q.A, point) || right != evalQAPPolynomial(q.B, point) {
		t.Fatal("streamed QAP factors differ from witness interpolation")
	}
}

func checkQAPIdentities(t *testing.T, q *bqs.RankOneQAP, evaluation uint64) {
	t.Helper()
	point := new(fr.Element).SetUint64(evaluation)
	one := fr.One()
	var zAll, zRows, root, z0, z fr.Element
	zAll.Exp(*point, big.NewInt(int64(len(q.A)))).Sub(&zAll, &one)
	zRows.Exp(*point, big.NewInt(int64(len(q.Remainder)))).Sub(&zRows, &one)
	root.Sub(point, &q.Rho)
	if zAll.IsZero() || zRows.IsZero() || root.IsZero() {
		t.Fatal("QAP check requires a point outside the interpolation domain")
	}
	z0.Div(&zAll, &zRows)
	z.Div(&zAll, &root)
	left := evalQAPPolynomial(q.A, point)
	right := evalQAPPolynomial(q.B, point)
	left.Mul(&left, &right)
	remainder := evalQAPPolynomial(q.Remainder, point)
	left.Sub(&left, remainder.Mul(&remainder, &z0))
	other := evalQAPPolynomial(q.OtherQuotient, point)
	if !other.Mul(&other, &z).Equal(&left) {
		t.Fatal("other-copy QAP identity failed")
	}
	key := evalQAPPolynomial(q.KeyQuotient, point)
	key.Mul(&key, &zAll)
	var size, lagrange fr.Element
	size.SetUint64(uint64(len(q.A)))
	lagrange.Div(&q.Rho, &size).Mul(&lagrange, &z)
	if !key.Add(&key, &lagrange).Equal(&left) {
		t.Fatal("key-copy QAP identity failed")
	}
}

func evalQAPPolynomial(coefficients fr.Vector, point *fr.Element) (value fr.Element) {
	for i := len(coefficients) - 1; i >= 0; i-- {
		value.Mul(&value, point).Add(&value, &coefficients[i])
	}
	return value
}
