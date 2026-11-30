package praxis

import (
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"hash"
	"io"
	"math/big"

	bw6 "github.com/consensys/gnark-crypto/ecc/bw6-761"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

var ErrCiphertextDigest = errors.New("the opened ciphertext differs from its pinned SHA-256")

// Decrypt checks the statement witness, combines the two pairing sectors,
// and releases the payload after authentication. The search has explicit
// memory and iteration bounds.
func Decrypt(ctx context.Context, p Parameters, statement *bqs.WideLinkedSystem, binding [32]byte,
	packed []byte, payloadBytes int, src io.Reader, budget int64, search SearchBudget) ([]byte, error) {
	return decrypt(ctx, p, statement, binding, packed, payloadBytes, src, budget, search, nil)
}

// DecryptPinned checks the digest of the complete stream before starting the
// signed search, while retaining the payload authentication check.
func DecryptPinned(ctx context.Context, p Parameters, statement *bqs.WideLinkedSystem, binding [32]byte,
	packed []byte, payloadBytes int, src io.Reader, budget int64, search SearchBudget, ciphertextSHA [sha256.Size]byte) ([]byte, error) {
	return decrypt(ctx, p, statement, binding, packed, payloadBytes, src, budget, search, &ciphertextSHA)
}

func decrypt(ctx context.Context, p Parameters, statement *bqs.WideLinkedSystem, binding [32]byte,
	packed []byte, payloadBytes int, src io.Reader, budget int64, search SearchBudget, ciphertextSHA *[sha256.Size]byte) ([]byte, error) {
	if search.BabySteps <= 0 || search.GiantSteps <= 0 {
		return nil, ErrSearchBudget
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var streamHash hash.Hash
	if ciphertextSHA != nil && src != nil {
		streamHash = sha256.New()
		src = io.TeeReader(src, streamHash)
	}
	r, err := OpenCiphertext(p, statement, binding, payloadBytes, src, budget)
	if err != nil {
		return nil, err
	}
	r.src = bufio.NewReaderSize(r.src, 128<<10)
	if err := statement.CheckRows(packed); err != nil {
		return nil, err
	}
	matrix, err := NewFormMatrix(r.seed, p.RingDegree, p.MatrixRows)
	if err != nil {
		return nil, err
	}
	form, err := matrix.WitnessForm(packed, r.layout.bits)
	if err != nil {
		return nil, err
	}
	weights, err := BuildWeights(form, p.ExtensionConstant, p.LeftLegs)
	if err != nil {
		return nil, err
	}
	if weights.U[0].IsZero() {
		return nil, errors.New("Praxis witness has zero key weight")
	}
	// Zero is outside every multiplicative FFT subgroup. The comparison
	// point checks interpolation and is independent of the secret tau.
	qap, err := statement.BuildUnpaddedKeyQuotient(packed, fr.Element{})
	if err != nil {
		return nil, err
	}
	combined, err := r.combine(ctx, packed, qap, weights)
	if err != nil {
		return nil, err
	}
	if streamHash != nil && [sha256.Size]byte(streamHash.Sum(nil)) != *ciphertextSHA {
		return nil, ErrCiphertextDigest
	}
	center, bound := searchCenter(packed, r.layout.bits, p.SearchRange)
	weight := weights.U[0]
	target := r.signedSearchTarget(combined, weight, center)
	delta, err := searchSigned(ctx, combined.psi[1], target, bound, search)
	if err != nil {
		return nil, err
	}
	return r.openPayload(combined, weight, delta.Add(delta, center))
}

func (r *CiphertextReader) signedSearchTarget(combined combinedCiphertext, weight fr.Element, center *big.Int) bw6.GT {
	var term, target bw6.GT
	negativeWeight := weight.BigInt(new(big.Int))
	term.Exp(r.alphaKey, negativeWeight.Neg(negativeWeight))
	target.Mul(&combined.lambda[1], &term)
	term.Exp(combined.psi[1], new(big.Int).Neg(center))
	target.Mul(&target, &term)
	return target
}

func (r *CiphertextReader) openPayload(combined combinedCiphertext, weight fr.Element, randomizer *big.Int) ([]byte, error) {
	var term, key bw6.GT
	term.Exp(combined.psi[0], new(big.Int).Neg(randomizer))
	key.Mul(&combined.lambda[0], &term)
	var inverseWeight fr.Element
	inverseWeight.Inverse(&weight)
	key.Exp(key, inverseWeight.BigInt(new(big.Int)))
	aead, err := payloadCipher(key)
	if err != nil {
		return nil, err
	}
	nonce := r.header[headerBytes-nonceBytes-4 : headerBytes-4]
	return aead.Open(nil, nonce, r.payload, r.header[:])
}
