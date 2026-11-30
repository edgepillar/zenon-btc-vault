//go:build praxis_measurement

package praxis

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math/big"
	"time"

	bw6 "github.com/consensys/gnark-crypto/ecc/bw6-761"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

type AuxiliaryOpeningMeasurement struct {
	Bytes, PrefixBytes                                                          int64
	PrefixRecords                                                               int
	PrefixSHA256                                                                [sha256.Size]byte
	WitnessPreparation, Fold, ReadPrefix, Encode, Quotient, Combination, Search time.Duration
}

// MeasureAuxiliaryOpening writes a coordinate prefix and folds the selected
// suffix coordinates in Fr with the same coins. The ordinary point reader
// combines the prefix with that sum and the encoded auxiliary section.
// With a search budget, the fixture recovers the sampled randomizer through
// production search before authenticating its payload.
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
	result.PrefixRecords = min(16, layout.bits+1)
	retainedBytes += int64(result.PrefixRecords) * int64(recordBytes)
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
	if err := writePayload(writer, coins, binding, layout.digest(statementID), seed, payload); err != nil {
		return result, err
	}
	started = time.Now()
	suffix, randomizer, err := foldAuxiliaryWitness(ctx, writer, layout, statement, matrix, packed, form, coins, result.PrefixRecords)
	if err != nil {
		return result, err
	}
	result.Fold = time.Since(started)
	result.PrefixBytes = writer.written
	result.PrefixSHA256 = sha256.Sum256(encoded.Bytes())
	started = time.Now()
	if err := writeBases(writer, layout, coins); err != nil {
		return result, err
	}
	result.Encode = time.Since(started)
	if writer.written != retainedBytes {
		return result, errors.New("the auxiliary section differs from its planned length")
	}
	result.Bytes = writer.written - result.PrefixBytes
	input := bytes.NewReader(encoded.Bytes())
	reader, err := OpenCiphertext(p, statement, binding, len(payload), input, size)
	if err != nil {
		return result, err
	}
	started = time.Now()
	sums, err := reader.sumCoordinates(ctx, packed, result.PrefixRecords, coordinateDecoders{decodeCoordinateG1, decodeCoordinateG2})
	if err != nil {
		return result, err
	}
	result.ReadPrefix = time.Since(started)
	if int64(input.Len()) != result.Bytes || reader.coordinates != result.PrefixRecords {
		return result, errors.New("the Praxis prefix reader did not reach the auxiliary section")
	}
	addAuxiliaryWitnessSums(&sums, suffix)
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
	matrix *FormMatrix, packed []byte, form fr.Vector, coins encryptionCoins, records int) (witnessSums, fr.Element, error) {
	constant, randomizers, err := sampleCentered(ctx, l.bits, l.SearchRange)
	if err != nil {
		return witnessSums{}, fr.Element{}, err
	}
	type prefixCoordinate struct{ a, b, randomizer fr.Element }
	prefix := make([]prefixCoordinate, records)
	var randomizer, a, b, suffixRandomizer fr.Element
	suffixSelected := false
	err = statement.EvaluateUnpaddedFactors(coins.tau, func(i int, left, right fr.Element) error {
		if i%4096 == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		r := constant
		if i > 0 {
			r.SetUint64(randomizers[i-1])
		}
		selected := i == 0 || packed[(i-1)/8]&(1<<((i-1)%8)) != 0
		if i < records {
			prefix[i] = prefixCoordinate{left, right, r}
			if selected {
				randomizer.Add(&randomizer, &r)
			}
		} else if selected {
			suffixSelected = true
			a.Add(&a, &left)
			b.Add(&b, &right)
			suffixRandomizer.Add(&suffixRandomizer, &r)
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
	left := make(fr.Vector, 0, records*l.g1PerCoordinate)
	right := make(fr.Vector, 0, records*l.g2PerCoordinate/2)
	err = matrix.EvaluateColumns(records-1, points, func(i int, values [3]fr.Element) error {
		y, err := randomField(false)
		if err != nil {
			return err
		}
		coordinate := prefix[i]
		left, right = coordinateScalars(l, coins, left, right, coordinate.a, coordinate.b, y, coordinate.randomizer, values)
		if i == 0 || packed[(i-1)/8]&(1<<((i-1)%8)) != 0 {
			for j := range forms {
				forms[j].Sub(&forms[j], &values[j])
			}
		}
		return nil
	})
	if err != nil {
		return witnessSums{}, fr.Element{}, err
	}
	if err := w.writeCoordinateBatch(l, left, right); err != nil {
		return witnessSums{}, fr.Element{}, err
	}
	// The suffix's sum of independent y coordinates is uniform when
	// at least one suffix coordinate is selected. An empty sum is zero.
	var suffixY fr.Element
	if suffixSelected {
		suffixY, err = randomField(false)
		if err != nil {
			return witnessSums{}, fr.Element{}, err
		}
	} else if !forms[0].IsZero() || !forms[1].IsZero() || !forms[2].IsZero() {
		return witnessSums{}, fr.Element{}, errors.New("the unselected Praxis suffix has a nonzero form sum")
	}
	left, right = coordinateScalars(l, coins, left[:0], right[:0], a, b, suffixY, suffixRandomizer, forms)
	g1, g2 := w.mulG1(left), w.pairedG2(right)
	leftSums, rightSums := make([]bw6.G1Jac, len(g1)), make([]bw6.G2Jac, len(g2))
	for i := range g1 {
		leftSums[i].FromAffine(&g1[i])
	}
	for i := range g2 {
		rightSums[i].FromAffine(&g2[i])
	}
	randomizer.Add(&randomizer, &suffixRandomizer)
	return l.coordinateSums(leftSums, rightSums), randomizer, nil
}

func addAuxiliaryWitnessSums(prefix *witnessSums, suffix witnessSums) {
	prefix.cancel.Add(&prefix.cancel, &suffix.cancel)
	for i := range prefix.left {
		for j := range prefix.left[i] {
			prefix.left[i][j].Add(&prefix.left[i][j], &suffix.left[i][j])
		}
		for j := range prefix.right[i] {
			for k := range prefix.right[i][j] {
				prefix.right[i][j][k].Add(&prefix.right[i][j][k], &suffix.right[i][j][k])
			}
		}
	}
}
