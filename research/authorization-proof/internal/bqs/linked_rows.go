package bqs

import (
	"errors"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/constraint"
)

type scaledProduct[E any] struct {
	productFactors
	scale E
}

type productRow[E any] struct {
	left, right, out constraint.LinearExpression
	extra            []scaledProduct[E]
}

type productRowBuffer[E any] struct {
	forms [3]constraint.LinearExpression
	extra []scaledProduct[E]
}

type productScalar[E any] interface {
	scalarPointer[E]
	Neg(*E) *E
	SetOne() *E
}

func splitProductRow[E any, P productScalar[E]](raw *constraint.R1C, plan *productSubstitution,
	coefficients []E, isFixed func(constraint.LinearExpression) bool,
	fixedValue func(constraint.LinearExpression) E, buffer *productRowBuffer[E]) (productRow[E], error) {
	if plan == nil {
		return productRow[E]{left: raw.L, right: raw.R, out: raw.O}, nil
	}
	buffer.extra = buffer.extra[:0]
	for side, form := range [...]constraint.LinearExpression{raw.L, raw.R, raw.O} {
		start := len(buffer.extra)
		buffer.forms[side] = buffer.forms[side][:0]
		for _, term := range form {
			definition, substitute := plan.definitions[term.WireID()]
			if !substitute || term.IsConstant() {
				buffer.forms[side] = append(buffer.forms[side], term)
				continue
			}
			if term.CoeffID() != constraint.CoeffIdZero {
				buffer.extra = append(buffer.extra, scaledProduct[E]{definition, coefficients[term.CoeffID()]})
			}
		}
		if len(buffer.extra) == start {
			continue
		}
		var multiplier E
		if side == 2 {
			P(&multiplier).SetOne()
			P(&multiplier).Neg(&multiplier)
		} else {
			opposite := [...]constraint.LinearExpression{raw.R, raw.L}[side]
			if !isFixed(opposite) {
				return productRow[E]{}, errors.New("product substitution would exceed degree two")
			}
			multiplier = fixedValue(opposite)
		}
		for j := start; j < len(buffer.extra); j++ {
			scale := &buffer.extra[j].scale
			P(scale).Mul(scale, &multiplier)
		}
	}
	return productRow[E]{left: buffer.forms[0], right: buffer.forms[1], out: buffer.forms[2], extra: buffer.extra}, nil
}

// walkProductRows emits the retained equations as sums of products. The
// supplied row and its slices are valid only during the visit.
func (s linkedStage) walkProductRows(visit func(int, productRow[fr.Element]) error) error {
	index := s.firstRow
	var buffer productRowBuffer[fr.Element]
	return s.layout.walkRows(func(i int, raw *constraint.R1C) error {
		if s.products != nil && s.products.omit[i] {
			return nil
		}
		row, err := splitProductRow[fr.Element, *fr.Element](raw, s.products, s.layout.source.Coefficients, s.layout.fixedForm,
			func(form constraint.LinearExpression) fr.Element { return s.layout.linear(form, s.layout.fixed) }, &buffer)
		if err != nil {
			return err
		}
		err = visit(index, row)
		index++
		return err
	})
}

type evaluatedProduct[E any] struct{ left, right, value E }

func (s *LinkedSystem) visitSatisfiedProducts(packed []byte, coset int, visit func(int, []evaluatedProduct[fr.Element], fr.Element) error) error {
	var products []evaluatedProduct[fr.Element]
	return s.visitPackedStages(packed, func(stage linkedStage, values fr.Vector) error {
		return stage.walkProductRows(func(index int, row productRow[fr.Element]) error {
			if len(row.extra)+2 > coset {
				return errors.New("quadratic row exceeds the QAP coset size")
			}
			var out fr.Element
			var valid bool
			products, out, valid = evaluateProductRow[fr.Element, *fr.Element](row,
				func(form constraint.LinearExpression) fr.Element { return stage.layout.linear(form, values) }, products)
			if !valid {
				return &RejectedRow{Index: index}
			}
			return visit(index, products, out)
		})
	})
}

func evaluateProductRow[E comparable, P scalarPointer[E]](row productRow[E], linear func(constraint.LinearExpression) E,
	buffer []evaluatedProduct[E]) ([]evaluatedProduct[E], E, bool) {
	products := append(buffer[:0], evaluatedProduct[E]{left: linear(row.left), right: linear(row.right)})
	for _, extra := range row.extra {
		left, right := linear(extra.left), linear(extra.right)
		P(&right).Mul(&right, &extra.scale)
		products = append(products, evaluatedProduct[E]{left: left, right: right})
	}
	var sum E
	for i := range products {
		product := &products[i]
		P(&product.value).Mul(&product.left, &product.right)
		P(&sum).Add(&sum, &product.value)
	}
	out := linear(row.out)
	return products, out, sum == out
}
