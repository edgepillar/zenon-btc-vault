package bqs

import (
	"errors"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/constraint"
)

type scaledProduct struct {
	productFactors
	scale fr.Element
}

type productRow struct {
	left, right, out constraint.LinearExpression
	extra            []scaledProduct
}

// walkProductRows emits the retained equations as sums of products. The
// supplied row and its slices are valid only during the visit.
func (s linkedStage) walkProductRows(visit func(int, productRow) error) error {
	index := s.firstRow
	var forms [3]constraint.LinearExpression
	var extra []scaledProduct
	return s.layout.walkRows(func(i int, raw *constraint.R1C) error {
		row := productRow{left: raw.L, right: raw.R, out: raw.O}
		if s.products != nil {
			if s.products.omit[i] {
				return nil
			}
			extra = extra[:0]
			for side, form := range [...]constraint.LinearExpression{raw.L, raw.R, raw.O} {
				start := len(extra)
				forms[side] = forms[side][:0]
				for _, term := range form {
					definition, substitute := s.products.definitions[term.WireID()]
					if !substitute || term.IsConstant() {
						forms[side] = append(forms[side], term)
						continue
					}
					if term.CoeffID() != constraint.CoeffIdZero {
						extra = append(extra, scaledProduct{definition, s.layout.source.Coefficients[term.CoeffID()]})
					}
				}
				if len(extra) > start {
					multiplier := fr.One()
					if side == 2 {
						multiplier.Neg(&multiplier)
					} else {
						opposite := [...]constraint.LinearExpression{raw.R, raw.L}[side]
						if !s.layout.fixedForm(opposite) {
							return errors.New("product substitution would exceed degree two")
						}
						multiplier = s.layout.linear(opposite, s.layout.fixed)
					}
					for j := start; j < len(extra); j++ {
						extra[j].scale.Mul(&extra[j].scale, &multiplier)
					}
				}
			}
			row = productRow{left: forms[0], right: forms[1], out: forms[2], extra: extra}
		}
		err := visit(index, row)
		index++
		return err
	})
}

type evaluatedProduct struct{ left, right, value fr.Element }

func (s *LinkedSystem) visitSatisfiedProducts(packed []byte, coset int, visit func(int, []evaluatedProduct, fr.Element) error) error {
	var products []evaluatedProduct
	return s.visitPackedStages(packed, func(stage linkedStage, values fr.Vector) error {
		return stage.walkProductRows(func(index int, row productRow) error {
			if len(row.extra)+2 > coset {
				return errors.New("quadratic row exceeds the QAP coset size")
			}
			layout := stage.layout
			products = append(products[:0], evaluatedProduct{left: layout.linear(row.left, values), right: layout.linear(row.right, values)})
			for _, extra := range row.extra {
				left, right := layout.linear(extra.left, values), layout.linear(extra.right, values)
				products = append(products, evaluatedProduct{left: left, right: *right.Mul(&right, &extra.scale)})
			}
			out := layout.linear(row.out, values)
			var sum fr.Element
			for i := range products {
				product := &products[i]
				product.value.Mul(&product.left, &product.right)
				sum.Add(&sum, &product.value)
			}
			if !sum.Equal(&out) {
				return &RejectedRow{Index: index}
			}
			return visit(index, products, out)
		})
	})
}
