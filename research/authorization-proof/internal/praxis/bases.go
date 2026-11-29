package praxis

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
)

type scalarBatch struct {
	values fr.Vector
	write  func(fr.Vector) error
}

func (b *scalarBatch) add(value fr.Element) error {
	b.values = append(b.values, value)
	if len(b.values) == cap(b.values) {
		return b.flush()
	}
	return nil
}

func (b *scalarBatch) flush() error {
	if len(b.values) == 0 {
		return nil
	}
	err := b.write(b.values)
	b.values = b.values[:0]
	return err
}

func writeBases(w *pointWriter, l cipherLayout, c encryptionCoins) error {
	batch := scalarBatch{values: make(fr.Vector, 0, 4096), write: w.writeG1}
	power := c.zeta
	for range l.quotientWidth {
		if err := batch.add(power); err != nil {
			return err
		}
		power.Mul(&power, &c.tau)
	}
	power = c.zetaRem
	for i := range l.remainderWidth {
		if i%l.coset != 0 {
			if err := batch.add(power); err != nil {
				return err
			}
		}
		power.Mul(&power, &c.tau)
	}
	if err := batch.flush(); err != nil {
		return err
	}
	batch.write = w.writeG2
	for _, leg := range c.right {
		if err := batch.add(leg.scale); err != nil {
			return err
		}
	}
	for _, section := range []struct {
		chunks, width int
		ordinary, key fr.Element
		mask          fr.Element
	}{
		{l.QuotientChunks, l.quotientWidth, c.domain.OtherVanishing, c.domain.KeyVanishing, c.zeta},
		{l.RemainderChunks, l.remainderWidth, c.domain.RemainderVanishing, c.domain.RemainderVanishing, c.zetaRem},
	} {
		var ordinary, key, step fr.Element
		ordinary.Div(&section.ordinary, &section.mask)
		key.Div(&section.key, &section.mask)
		step.Exp(c.tau, big.NewInt(int64(section.width)))
		for range section.chunks {
			for i, leg := range c.right {
				for j, left := range c.left {
					value := ordinary
					if i == 0 && j == 0 {
						value = key
					}
					value.Mul(&value, &leg.scale).Mul(&value, &left)
					if err := batch.add(value); err != nil {
						return err
					}
				}
			}
			ordinary.Mul(&ordinary, &step)
			key.Mul(&key, &step)
		}
	}
	var vanishing, piOverCancel fr.Element
	vanishing.Exp(c.upsilon, big.NewInt(int64(l.forms))).Sub(&vanishing, &l.ExtensionConstant)
	piOverCancel.Div(&c.pi, &c.zetaCancel)
	for _, section := range []struct {
		multiplier fr.Element
		first, end int
		width      int
	}{
		{vanishing, 0, 3, l.forms - 1},
		{c.epsilon, 0, 3, 2*l.forms - 1},
		{c.inverseEpsilon, 1, 3, 2*l.forms - 1},
	} {
		var base fr.Element
		base.Mul(&piOverCancel, &section.multiplier)
		for _, eta := range c.eta[section.first:section.end] {
			power.Mul(&base, &eta)
			for range section.width {
				if err := batch.add(power); err != nil {
					return err
				}
				power.Mul(&power, &c.upsilon)
			}
		}
	}
	return batch.flush()
}
