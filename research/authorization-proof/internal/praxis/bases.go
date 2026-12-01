package praxis

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
)

type scalarBatch[E any] struct {
	values []E
	write  func([]E) error
}

func (b *scalarBatch[E]) add(value E) error {
	b.values = append(b.values, value)
	if len(b.values) == cap(b.values) {
		return b.flush()
	}
	return nil
}

func (b *scalarBatch[E]) flush() error {
	if len(b.values) == 0 {
		return nil
	}
	err := b.write(b.values)
	b.values = b.values[:0]
	return err
}

func writeBases(w *pointWriter, l cipherLayout, c encryptionCoins) error {
	return writeCurveBases[fr.Element, *fr.Element](l.streamLayout, c, w.writeG1, w.writeG2)
}

func writeCurveBases[E any, P encryptionScalar[E]](l streamLayout[E], c curveCoins[E], writeG1, writeG2 func([]E) error) error {
	batch := scalarBatch[E]{values: make([]E, 0, 4096), write: writeG1}
	power := c.zeta
	for range l.quotientWidth {
		if err := batch.add(power); err != nil {
			return err
		}
		P(&power).Mul(&power, &c.tau)
	}
	power = c.zetaRem
	for i := range l.remainderWidth {
		if i%l.coset != 0 {
			if err := batch.add(power); err != nil {
				return err
			}
		}
		P(&power).Mul(&power, &c.tau)
	}
	if err := batch.flush(); err != nil {
		return err
	}
	batch.write = writeG2
	for _, leg := range c.right {
		if err := batch.add(leg.scale); err != nil {
			return err
		}
	}
	for _, section := range []struct {
		chunks, width int
		ordinary, key E
		mask          E
	}{
		{l.QuotientChunks, l.quotientWidth, c.domain.OtherVanishing, c.domain.KeyVanishing, c.zeta},
		{l.RemainderChunks, l.remainderWidth, c.domain.RemainderVanishing, c.domain.RemainderVanishing, c.zetaRem},
	} {
		var ordinary, key, step E
		P(&ordinary).Div(&section.ordinary, &section.mask)
		P(&key).Div(&section.key, &section.mask)
		P(&step).Exp(c.tau, big.NewInt(int64(section.width)))
		for range section.chunks {
			for i, leg := range c.right {
				for j, left := range c.left {
					value := ordinary
					if i == 0 && j == 0 {
						value = key
					}
					P(&value).Mul(&value, &leg.scale)
					P(&value).Mul(&value, &left)
					if err := batch.add(value); err != nil {
						return err
					}
				}
			}
			P(&ordinary).Mul(&ordinary, &step)
			P(&key).Mul(&key, &step)
		}
	}
	var vanishing, piOverCancel E
	P(&vanishing).Exp(c.upsilon, big.NewInt(int64(l.forms)))
	P(&vanishing).Sub(&vanishing, &l.ExtensionConstant)
	P(&piOverCancel).Div(&c.pi, &c.zetaCancel)
	for _, section := range []struct {
		multiplier E
		first, end int
		width      int
	}{
		{vanishing, 0, 3, l.forms - 1},
		{c.epsilon, 0, 3, 2*l.forms - 1},
		{c.inverseEpsilon, 1, 3, 2*l.forms - 1},
	} {
		var base E
		P(&base).Mul(&piOverCancel, &section.multiplier)
		for _, eta := range c.eta[section.first:section.end] {
			P(&power).Mul(&base, &eta)
			for range section.width {
				if err := batch.add(power); err != nil {
					return err
				}
				P(&power).Mul(&power, &c.upsilon)
			}
		}
	}
	return batch.flush()
}
