package bqs

import (
	"errors"
	"math/big"
	"math/bits"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/fft"
)

var ErrInterpolationPoint = errors.New("point is in the BN254 QAP interpolation subgroup")

type domainEvaluation[E any] struct {
	KeyVanishing, OtherVanishing, RemainderVanishing, RhoBasis E
}

// DomainEvaluation contains the public polynomials used in the BN254 Praxis
// ciphertext bases. RemainderVanishing is Z0 and RhoBasis is L_rho.
type DomainEvaluation domainEvaluation[fr.Element]

// EvaluateUnpaddedDomain evaluates the public polynomials with one Booleanity
// point per retained witness bit.
func (s *LinkedQuadraticSystem) EvaluateUnpaddedDomain(point fr.Element) (DomainEvaluation, error) {
	size, rowPoints := QuadraticDomainSize(s.Constraints(), s.WitnessBits(), s.coset)
	values, err := evaluateUnpaddedDomain[fr.Element, *fr.Element](point, size, rowPoints, s.WitnessBits(), fft.Generator, ErrInterpolationPoint)
	return DomainEvaluation(values), err
}

type domainScalar[E any] interface {
	interpolationScalar[E]
	Div(*E, *E) *E
}

func evaluateUnpaddedDomain[E any, P domainScalar[E]](point E, size, rowPoints, witnessBits int,
	generatorFor func(uint64) (E, error), invalidPoint error) (domainEvaluation[E], error) {
	var result domainEvaluation[E]
	generator, err := generatorFor(uint64(size))
	if err != nil {
		return result, err
	}
	ambient := subgroupVanishing[E, P](point, uint64(size))
	if P(&ambient).IsZero() {
		return result, invalidPoint
	}
	omitted := newOmittedCosets[E, P](generator, size, rowPoints+witnessBits+2)
	removed := omitted.evaluate(point)
	P(&result.KeyVanishing).Div(&ambient, &removed)
	var rho, delta, cardinality E
	P(&rho).Exp(generator, big.NewInt(int64(reverseIndex(rowPoints+1, bits.Len(uint(size-1))))))
	P(&delta).Sub(&point, &rho)
	P(&result.OtherVanishing).Div(&result.KeyVanishing, &delta)
	rowVanishing := subgroupVanishing[E, P](point, uint64(rowPoints))
	P(&result.RemainderVanishing).Div(&result.KeyVanishing, &rowVanishing)
	rhoWeight := omitted.evaluate(rho)
	P(&cardinality).SetUint64(uint64(size))
	P(&result.RhoBasis).Mul(&result.OtherVanishing, &rhoWeight)
	P(&result.RhoBasis).Mul(&result.RhoBasis, &rho)
	P(&result.RhoBasis).Div(&result.RhoBasis, &cardinality)
	return result, nil
}

func subgroupVanishing[E any, P interpolationScalar[E]](point E, size uint64) (value E) {
	var one E
	P(&one).SetOne()
	P(&value).Exp(point, new(big.Int).SetUint64(size))
	P(&value).Sub(&value, &one)
	return value
}
