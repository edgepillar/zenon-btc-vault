//go:build praxis_measurement

package praxis

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"math/big"
	"time"

	bw6 "github.com/consensys/gnark-crypto/ecc/bw6-761"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

type AuxiliaryOpeningMeasurement struct {
	Bytes                                                           int64
	WitnessPreparation, Fold, Encode, Quotient, Combination, Search time.Duration
}

// MeasureAuxiliaryOpening uses the encryptor's coins to fold selected
// coordinates in Fr. It encodes and combines the real auxiliary section and
// checks the signed-search equation against the sampled randomizer sum.
// With a search budget, the fixture recovers the sum through the production
// search before authenticating the payload. The coordinate stream is folded
// before encoding.
func MeasureAuxiliaryOpening(ctx context.Context, p Parameters, statement *bqs.WideLinkedSystem,
	binding [32]byte, packed, payload []byte, search *SearchBudget) (AuxiliaryOpeningMeasurement, error) {
	var result AuxiliaryOpeningMeasurement
	layout, err := newCipherLayout(p, statement)
	if err != nil {
		return result, err
	}
	size, err := layout.ciphertextSize(len(payload))
	if err != nil {
		return result, err
	}
	recordBytes := layout.g1PerCoordinate*bw6.SizeOfG1AffineCompressed + layout.g2PerCoordinate*bw6.SizeOfG2AffineCompressed
	retainedBytes := size - int64(layout.bits+1)*int64(recordBytes)
	if retainedBytes <= 0 || retainedBytes > 256<<20 {
		return result, ErrCiphertextBudget
	}
	statementID, err := statement.StatementDigest()
	if err != nil {
		return result, err
	}
	started := time.Now()
	if err := statement.CheckRows(packed); err != nil {
		return result, err
	}
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return result, err
	}
	matrix, err := NewFormMatrix(seed, p.RingDegree, p.MatrixRows)
	if err != nil {
		return result, err
	}
	form, err := matrix.WitnessForm(packed, layout.bits)
	if err != nil {
		return result, err
	}
	weights, err := BuildWeights(form, p.ExtensionConstant, p.LeftLegs)
	if err != nil {
		return result, err
	}
	weight := weights.U[0]
	if weight.IsZero() {
		return result, errors.New("Praxis witness has zero key weight")
	}
	result.WitnessPreparation = time.Since(started)

	coins, err := newEncryptionCoins(ctx, layout, statement)
	if err != nil {
		return result, err
	}
	var encoded bytes.Buffer
	encoded.Grow(int(retainedBytes))
	writer, err := newPointWriter(ctx, &encoded, retainedBytes, coins.alpha)
	if err != nil {
		return result, err
	}
	started = time.Now()
	sums, randomizer, err := foldAuxiliaryWitness(ctx, writer, layout, statement, packed, form, coins)
	if err != nil {
		return result, err
	}
	result.Fold = time.Since(started)
	if err := writePayload(writer, coins, binding, layout.digest(statementID), seed, payload); err != nil {
		return result, err
	}
	beforeBases := writer.written
	started = time.Now()
	if err := writeBases(writer, layout, coins); err != nil {
		return result, err
	}
	result.Encode = time.Since(started)
	if writer.written != retainedBytes {
		return result, errors.New("the auxiliary section differs from its planned length")
	}
	result.Bytes = writer.written - beforeBases
	reader, err := OpenCiphertext(p, statement, binding, len(payload), bytes.NewReader(encoded.Bytes()), size)
	if err != nil {
		return result, err
	}
	started = time.Now()
	qap, err := statement.BuildUnpaddedKeyQuotient(packed, fr.Element{})
	if err != nil {
		return result, err
	}
	result.Quotient = time.Since(started)
	started = time.Now()
	combined, err := reader.combineBases(ctx, sums, qap, weights)
	if err != nil {
		return result, err
	}
	result.Combination = time.Since(started)

	exponent := randomizer.BigInt(new(big.Int))
	center, bound := searchCenter(packed, layout.bits, p.SearchRange)
	var offset, magnitude big.Int
	offset.Sub(exponent, center)
	target := reader.signedSearchTarget(combined, weight, center)
	var expected bw6.GT
	if magnitude.Abs(&offset).Cmp(bound) > 0 || !expected.Exp(combined.psi[1], &offset).Equal(&target) {
		return result, errors.New("the auxiliary pairing product differs from the sampled signed-search equation")
	}
	if search != nil {
		started = time.Now()
		found, err := searchSigned(ctx, combined.psi[1], target, bound, *search)
		if err != nil {
			return result, err
		}
		result.Search = time.Since(started)
		if found == nil || found.Cmp(&offset) != 0 {
			return result, errors.New("the signed search recovered a different exponent")
		}
		exponent = found.Add(found, center)
	}
	opened, err := reader.openPayload(combined, weight, exponent)
	if err != nil || !bytes.Equal(opened, payload) {
		return result, errors.New("the auxiliary pairing product did not authenticate the fixture payload")
	}
	return result, nil
}

func foldAuxiliaryWitness(ctx context.Context, w *pointWriter, l cipherLayout, statement *bqs.WideLinkedSystem,
	packed []byte, form fr.Vector, coins encryptionCoins) (witnessSums, fr.Element, error) {
	randomizer, randomizers, err := sampleCentered(ctx, l.bits, l.SearchRange)
	if err != nil {
		return witnessSums{}, fr.Element{}, err
	}
	var a, b fr.Element
	err = statement.EvaluateUnpaddedFactors(coins.tau, func(i int, left, right fr.Element) error {
		if i%4096 == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		if i == 0 || packed[(i-1)/8]&(1<<((i-1)%8)) != 0 {
			a.Add(&a, &left)
			b.Add(&b, &right)
			if i > 0 {
				var term fr.Element
				randomizer.Add(&randomizer, term.SetUint64(randomizers[i-1]))
			}
		}
		return nil
	})
	if err != nil {
		return witnessSums{}, fr.Element{}, err
	}
	points, err := TieEvaluationPoints(l.ExtensionConstant, l.forms, coins.upsilon)
	if err != nil {
		return witnessSums{}, fr.Element{}, err
	}
	var forms [3]fr.Element
	for i, point := range points {
		for j := len(form) - 1; j >= 0; j-- {
			forms[i].Mul(&forms[i], &point).Add(&forms[i], &form[j])
		}
	}
	// The sum of the independent y coordinates is uniform since the
	// constant coordinate is always selected.
	y, err := randomField(false)
	if err != nil {
		return witnessSums{}, fr.Element{}, err
	}
	left, right := coordinateScalars(l, coins, nil, nil, a, b, y, randomizer, forms)
	g1, g2 := w.mulG1(left), w.pairedG2(right)
	leftSums, rightSums := make([]bw6.G1Jac, len(g1)), make([]bw6.G2Jac, len(g2))
	for i := range g1 {
		leftSums[i].FromAffine(&g1[i])
	}
	for i := range g2 {
		rightSums[i].FromAffine(&g2[i])
	}
	return l.coordinateSums(leftSums, rightSums), randomizer, nil
}
