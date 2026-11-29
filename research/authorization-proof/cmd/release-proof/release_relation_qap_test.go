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
	system, err := bqs.NewLinkedSystem(1, []bqs.LinkedBlock{{
		Source: source,
		Inputs: []bqs.LinkedInput{{Shared: -1, Fixed: output}, {Shared: 0}},
	}})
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
