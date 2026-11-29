package main

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

func checkRetainedG1QAP(t *testing.T, rows *bqs.RowMeasurement, assignment fr.Vector) {
	t.Helper()
	narrowed, err := rows.WithDerivedBooleanWidths()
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
	}
	packed[0] ^= 1
	_, err = rows.BuildRankOneQAP(packed)
	packed[0] ^= 1
	if err == nil {
		t.Fatal("QAP accepted a changed witness bit")
	}
	return qap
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
