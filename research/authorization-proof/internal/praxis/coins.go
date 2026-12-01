package praxis

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

type encryptionScalar[E any] interface {
	*E
	Add(*E, *E) *E
	Sub(*E, *E) *E
	Mul(*E, *E) *E
	Square(*E) *E
	Div(*E, *E) *E
	Exp(E, *big.Int) *E
	Inverse(*E) *E
	Neg(*E) *E
	SetOne() *E
	SetUint64(uint64) *E
	SetBigInt(*big.Int) *E
	SetBytes([]byte) *E
	SetRandom() (*E, error)
	IsZero() bool
	IsOne() bool
}

type encryptionCoins = curveCoins[fr.Element]

type curveCoins[E any] struct {
	tau, upsilon, epsilon, inverseEpsilon E
	alpha, pi, omega, omega12, omega22    E
	inverseOmega22, omegaRatio            E
	zeta, zetaRem, zetaCancel, kappa       E
	eta                                   [3]E
	left                                  []E
	right                                 []rightLeg[E]
	domain                                publicDomain[E]
}

type publicDomain[E any] struct {
	KeyVanishing, OtherVanishing, RemainderVanishing, RhoBasis E
}

type rightLeg[E any] struct {
	scale, upsilonPower, rotatedPower E
}

func randomField(nonzero bool) (fr.Element, error) {
	return randomCurveScalar[fr.Element, *fr.Element](nonzero)
}

func randomCurveScalar[E any, P encryptionScalar[E]](nonzero bool) (E, error) {
	for {
		var result E
		if _, err := P(&result).SetRandom(); err != nil {
			return result, err
		}
		if !nonzero || !P(&result).IsZero() {
			return result, nil
		}
	}
}

func newEncryptionCoins(ctx context.Context, l cipherLayout, statement *bqs.WideLinkedSystem) (encryptionCoins, error) {
	return newCurveCoins[fr.Element, *fr.Element](ctx, l.streamLayout, func(point fr.Element) (publicDomain[fr.Element], error) {
		domain, err := statement.EvaluateUnpaddedDomain(point)
		return publicDomain[fr.Element](domain), err
	}, bqs.ErrWideInterpolationPoint)
}

func newCurveCoins[E any, P encryptionScalar[E]](ctx context.Context, l streamLayout[E],
	evaluate func(E) (publicDomain[E], error), subgroupError error) (curveCoins[E], error) {
	c := curveCoins[E]{omega: l.omega}
	var err error
	for {
		if err := ctx.Err(); err != nil {
			return c, err
		}
		c.tau, err = randomCurveScalar[E, P](false)
		if err != nil {
			return c, err
		}
		c.domain, err = evaluate(c.tau)
		if !errors.Is(err, subgroupError) {
			break
		}
	}
	if err != nil {
		return c, err
	}
	c.omega12, err = randomCurveScalar[E, P](false)
	if err != nil {
		return c, err
	}
	var kindScales [3]E
	for _, dst := range []*E{&c.alpha, &c.pi, &c.upsilon, &c.omega22, &c.zeta, &c.zetaRem, &c.zetaCancel,
		&kindScales[0], &kindScales[1], &kindScales[2], &c.eta[0], &c.eta[1], &c.eta[2]} {
		*dst, err = randomCurveScalar[E, P](true)
		if err != nil {
			return c, err
		}
	}
	P(&c.inverseOmega22).Inverse(&c.omega22)
	P(&c.omegaRatio).Mul(&c.omega12, &c.inverseOmega22)
	c.left = make([]E, l.LeftLegs)
	var one, omegaSquared, upsilonSquared E
	P(&one).SetOne()
	P(&omegaSquared).Square(&c.omega)
	P(&upsilonSquared).Square(&c.upsilon)
	for {
		c.epsilon, err = randomCurveScalar[E, P](true)
		if err != nil {
			return c, err
		}
		omegaPower, upsilonPower := one, one
		valid := true
		for i := range c.left {
			left := P(&c.left[i])
			left.Mul(&c.epsilon, &omegaPower)
			left.Add(left, &one)
			if left.IsZero() {
				valid = false
				break
			}
			left.Mul(left, &c.pi)
			left.Mul(left, &upsilonPower)
			P(&omegaPower).Mul(&omegaPower, &omegaSquared)
			P(&upsilonPower).Mul(&upsilonPower, &upsilonSquared)
		}
		if valid {
			break
		}
	}
	P(&c.inverseEpsilon).Inverse(&c.epsilon)
	var rotated E
	P(&rotated).Mul(&c.omega, &c.upsilon)
	P(&rotated).Neg(&rotated)
	c.right = make([]rightLeg[E], l.legs)
	for i := range c.right {
		power := big.NewInt(int64(l.legExponent(i)))
		leg := &c.right[i]
		P(&leg.upsilonPower).Exp(c.upsilon, power)
		P(&leg.rotatedPower).Exp(rotated, power)
		P(&leg.rotatedPower).Mul(&leg.rotatedPower, &c.inverseEpsilon)
		P(&leg.scale).Mul(&kindScales[i/l.RightLegs], &leg.upsilonPower)
	}
	P(&c.kappa).Mul(&c.left[0], &c.right[0].scale)
	P(&c.kappa).Mul(&c.kappa, &c.domain.RhoBasis)
	return c, nil
}

// sampleCentered implements the integer sampler of Definition 5.3.
func sampleCentered(ctx context.Context, count int, width uint64) (fr.Element, []uint64, error) {
	return sampleCurveCentered[fr.Element, *fr.Element](ctx, count, width)
}

func sampleCurveCentered[E any, P encryptionScalar[E]](ctx context.Context, count int, width uint64) (E, []uint64, error) {
	var zeroCoordinate E
	reader := bufio.NewReaderSize(rand.Reader, 64<<10)
	bound := new(big.Int).SetUint64(width)
	values := make([]uint64, count)
	var sum, term big.Int
	for i := range values {
		if i%4096 == 0 {
			if err := ctx.Err(); err != nil {
				return zeroCoordinate, nil, err
			}
		}
		x, err := rand.Int(reader, bound)
		if err != nil {
			return zeroCoordinate, nil, err
		}
		values[i] = x.Uint64() + 2
		sum.Add(&sum, term.SetUint64(values[i]))
	}
	extra, err := rand.Int(reader, bound)
	if err != nil {
		return zeroCoordinate, nil, err
	}
	var centered big.Int
	centered.SetUint64(width+1).Mul(&centered, term.SetInt64(int64(count)))
	centered.Add(&centered, big.NewInt(1)).Rsh(&centered, 1)
	centered.Add(&centered, term.SetUint64(extra.Uint64()+2))
	centered.Sub(&centered, sum.Rsh(&sum, 1))
	P(&zeroCoordinate).SetBigInt(&centered)
	return zeroCoordinate, values, nil
}
