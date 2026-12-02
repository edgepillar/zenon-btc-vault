package directfp

import (
	"errors"
	"math/big"
	"slices"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
)

type foldedLowRow struct {
	value    frontend.Variable
	bits     int
	products int
}

type foldedLowBuilder struct {
	frontend.Builder[constraint.U64]
	rows           []foldedLowRow
	maxBits        int
	maxProducts    int
	narrowOperands int
	flushed        bool
}

// FoldedLowRowOptions bounds the Boolean row and optionally sets a
// lower operand limit for the packed four-bit Miller layout.
type FoldedLowRowOptions struct {
	MaxTerms       int
	NarrowOperands int
}

// PackFoldedLowRows groups exact integer low congruences within a
// constraint system. MaxTerms includes its linear term, matching the
// Boolean quadratic system's product budget.
func PackFoldedLowRows(builder frontend.NewBuilder, options FoldedLowRowOptions) frontend.NewBuilder {
	return func(scalar *big.Int, config frontend.CompileConfig) (frontend.Builder[constraint.U64], error) {
		if scalar.Cmp(fr.Modulus()) != 0 || options.MaxTerms < 2 {
			return nil, errors.New("folded low row packing requires BN254 and a quadratic product budget")
		}
		maxProducts := options.MaxTerms - 1
		narrowOperands := maxProducts / millerNarrowFormat.digits
		if options.NarrowOperands < 0 || options.NarrowOperands > narrowOperands {
			return nil, errors.New("four-bit Miller operand limit exceeds the packed product budget")
		}
		if options.NarrowOperands != 0 {
			narrowOperands = options.NarrowOperands
		}
		base, err := builder(scalar, config)
		if err != nil {
			return nil, err
		}
		packed := &foldedLowBuilder{
			Builder: base, maxBits: scalar.BitLen() - 1, maxProducts: maxProducts, narrowOperands: narrowOperands,
		}
		base.Defer(func(frontend.API) error {
			packed.flush()
			return nil
		})
		return packed, nil
	}
}

func (b *foldedLowBuilder) add(row foldedLowRow) {
	// A later compiler callback can add a row after this batch flushes.
	if b.flushed || row.bits > b.maxBits || row.products > b.maxProducts {
		b.AssertIsEqual(row.value, 0)
		return
	}
	b.rows = append(b.rows, row)
}

func (b *foldedLowBuilder) flush() {
	b.flushed = true
	// Prefer to place expensive rows first so smaller rows can fill
	// their remaining product budget.
	slices.SortStableFunc(b.rows, func(a, c foldedLowRow) int {
		if a.products != c.products {
			return c.products - a.products
		}
		return c.bits - a.bits
	})
	var packed []foldedLowRow
	for _, row := range b.rows {
		index := 0
		for index < len(packed) {
			group := packed[index]
			if group.bits+row.bits <= b.maxBits && group.products+row.products <= b.maxProducts {
				break
			}
			index++
		}
		if index == len(packed) {
			packed = append(packed, row)
			continue
		}
		// Each signed residue e_i has |e_i| < 2^bits_i. A packed
		// sum is smaller in magnitude than 2^totalBits < r, and
		// can vanish only when every successive residue vanishes.
		group := &packed[index]
		radix := new(big.Int).Lsh(big.NewInt(1), uint(group.bits))
		group.value = b.Add(group.value, b.Mul(radix, row.value))
		group.bits += row.bits
		group.products += row.products
	}
	for _, row := range packed {
		b.AssertIsEqual(row.value, 0)
	}
	b.rows = nil
}
