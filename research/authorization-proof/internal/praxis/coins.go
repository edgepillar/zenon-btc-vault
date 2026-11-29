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

type encryptionCoins struct {
	tau, upsilon, epsilon, inverseEpsilon fr.Element
	alpha, pi, omega, omega12, omega22    fr.Element
	inverseOmega22, omegaRatio            fr.Element
	zeta, zetaRem, zetaCancel, kappa      fr.Element
	eta                                   [3]fr.Element
	left                                  fr.Vector
	right                                 []rightLeg
	domain                                bqs.WideDomainEvaluation
}

type rightLeg struct {
	scale, upsilonPower, rotatedPower fr.Element
}

func randomField(nonzero bool) (fr.Element, error) {
	for {
		var result fr.Element
		if _, err := result.SetRandom(); err != nil {
			return fr.Element{}, err
		}
		if !nonzero || !result.IsZero() {
			return result, nil
		}
	}
}

func newEncryptionCoins(ctx context.Context, l cipherLayout, statement *bqs.WideLinkedSystem) (encryptionCoins, error) {
	var c encryptionCoins
	omega, err := extensionRoot(l.ExtensionConstant, l.forms)
	if err != nil {
		return c, err
	}
	c.omega = omega
	for {
		if err := ctx.Err(); err != nil {
			return c, err
		}
		c.tau, err = randomField(false)
		if err != nil {
			return c, err
		}
		c.domain, err = statement.EvaluateUnpaddedDomain(c.tau)
		if !errors.Is(err, bqs.ErrWideInterpolationPoint) {
			break
		}
	}
	if err != nil {
		return c, err
	}
	c.omega12, err = randomField(false)
	if err != nil {
		return c, err
	}
	var kindScales [3]fr.Element
	for _, dst := range []*fr.Element{&c.alpha, &c.pi, &c.upsilon, &c.omega22, &c.zeta, &c.zetaRem, &c.zetaCancel,
		&kindScales[0], &kindScales[1], &kindScales[2], &c.eta[0], &c.eta[1], &c.eta[2]} {
		*dst, err = randomField(true)
		if err != nil {
			return c, err
		}
	}
	c.inverseOmega22.Inverse(&c.omega22)
	c.omegaRatio.Mul(&c.omega12, &c.inverseOmega22)
	c.left = make(fr.Vector, l.LeftLegs)
	one := fr.One()
	var omegaSquared, upsilonSquared fr.Element
	omegaSquared.Square(&c.omega)
	upsilonSquared.Square(&c.upsilon)
	for {
		c.epsilon, err = randomField(true)
		if err != nil {
			return c, err
		}
		omegaPower, upsilonPower := one, one
		valid := true
		for i := range c.left {
			c.left[i].Mul(&c.epsilon, &omegaPower).Add(&c.left[i], &one)
			if c.left[i].IsZero() {
				valid = false
				break
			}
			c.left[i].Mul(&c.left[i], &c.pi).Mul(&c.left[i], &upsilonPower)
			omegaPower.Mul(&omegaPower, &omegaSquared)
			upsilonPower.Mul(&upsilonPower, &upsilonSquared)
		}
		if valid {
			break
		}
	}
	c.inverseEpsilon.Inverse(&c.epsilon)
	var rotated fr.Element
	rotated.Mul(&c.omega, &c.upsilon).Neg(&rotated)
	c.right = make([]rightLeg, l.legs)
	for i := range c.right {
		power := big.NewInt(int64(l.legExponent(i)))
		leg := &c.right[i]
		leg.upsilonPower.Exp(c.upsilon, power)
		leg.rotatedPower.Exp(rotated, power).Mul(&leg.rotatedPower, &c.inverseEpsilon)
		leg.scale.Mul(&kindScales[i/l.RightLegs], &leg.upsilonPower)
	}
	c.kappa.Mul(&c.left[0], &c.right[0].scale).Mul(&c.kappa, &c.domain.RhoBasis)
	return c, nil
}

// sampleCentered implements the integer sampler of Definition 5.3.
func sampleCentered(ctx context.Context, count int, width uint64) (fr.Element, []uint64, error) {
	reader := bufio.NewReaderSize(rand.Reader, 64<<10)
	bound := new(big.Int).SetUint64(width)
	values := make([]uint64, count)
	var sum, term big.Int
	for i := range values {
		if i%4096 == 0 {
			if err := ctx.Err(); err != nil {
				return fr.Element{}, nil, err
			}
		}
		x, err := rand.Int(reader, bound)
		if err != nil {
			return fr.Element{}, nil, err
		}
		values[i] = x.Uint64() + 2
		sum.Add(&sum, term.SetUint64(values[i]))
	}
	extra, err := rand.Int(reader, bound)
	if err != nil {
		return fr.Element{}, nil, err
	}
	var centered big.Int
	centered.SetUint64(width+1).Mul(&centered, term.SetInt64(int64(count)))
	centered.Add(&centered, big.NewInt(1)).Rsh(&centered, 1)
	centered.Add(&centered, term.SetUint64(extra.Uint64()+2))
	centered.Sub(&centered, sum.Rsh(&sum, 1))
	var zeroCoordinate fr.Element
	return *zeroCoordinate.SetBigInt(&centered), values, nil
}
