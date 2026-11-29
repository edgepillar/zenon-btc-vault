// Package bqs measures the factored Boolean quadratic equations obtained
// from the rows of a BN254 R1CS with fixed public inputs.
package bqs

import (
	"errors"
	"fmt"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/constraint"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
)

// Limit the packed witness to 128 MiB in the research prototype.
const maxWitnessBits = 1 << 30

// RowMeasurement stores the equations without expanding their linear forms.
// Public wires become multiples of the implicit Boolean coordinate w0 = 1.
// Each remaining wire is the linear form sum(2^j * b_j). The default uses
// fr.Bits bits. An explicit Boolean equation permits a single coordinate.
// Substituting these forms into L(w)*R(w) = O(w) yields one product per row.
// This preserves satisfaction of the rows. The Groth16 backend can impose
// additional obligations, including its commitment transcript.
type RowMeasurement struct {
	source          *bn254cs.R1CS
	fixed           []fr.Element
	wires           int
	bits            int
	constraints     int
	booleanWire     []bool
	omitBooleanRows bool
	aliases         map[int]constraint.LinearExpression
	aliasRows       []bool
	inputWidths     map[int]int
	inputBits       map[int]inputBit
}

func NewRowMeasurement(source *bn254cs.R1CS, public []fr.Element) (*RowMeasurement, error) {
	if source != nil && len(public) != source.GetNbPublicVariables() {
		return nil, errors.New("fixed public inputs must include the constant one wire")
	}
	return newRowMeasurement(source, public)
}

func newRowMeasurement(source *bn254cs.R1CS, fixed []fr.Element) (*RowMeasurement, error) {
	if source == nil || source.Type != constraint.SystemR1CS || source.GetNbConstraints() == 0 {
		return nil, errors.New("a nonempty BN254 R1CS is required")
	}
	if len(fixed) == 0 || !fixed[0].IsOne() {
		return nil, errors.New("fixed public inputs must include the constant one wire")
	}
	wires := source.GetNbPublicVariables() + source.GetNbSecretVariables() + source.GetNbInternalVariables()
	private := wires - len(fixed)
	if private < 0 || private > maxWitnessBits/fr.Bits {
		return nil, errors.New("Boolean witness exceeds the prototype limit")
	}
	return &RowMeasurement{
		source:      source,
		fixed:       append([]fr.Element(nil), fixed...),
		wires:       wires,
		bits:        private * fr.Bits,
		constraints: source.GetNbConstraints(),
	}, nil
}

// WitnessBits excludes the implicit coordinate w0.
func (s *RowMeasurement) WitnessBits() int {
	return s.bits
}

// Constraints counts the equations in the Boolean quadratic system.
func (s *RowMeasurement) Constraints() int {
	return s.constraints
}

// WithExplicitBooleanWidths replaces a field word with one bit only when a
// row explicitly enforces x*(1-x)=0. Both solutions of that polynomial carry
// over to the narrower word. Remaining words still reduce modulo Fr.
func (s *RowMeasurement) WithExplicitBooleanWidths() (*RowMeasurement, error) {
	if s.booleanWire != nil {
		return s, nil
	}
	narrowed := *s
	private := s.wires - len(s.fixed)
	iter := s.source.GetR1CIterator()
	columns, single, err := explicitBooleanColumns(iter.Next, s.source.GetNbConstraints(), len(s.fixed), s.wires)
	if err != nil {
		return nil, err
	}
	narrowed.booleanWire = columns
	narrowed.bits = private*fr.Bits - single*(fr.Bits-1)
	return &narrowed, nil
}

func explicitBooleanColumns(next func() *constraint.R1C, constraints, first, wires int) ([]bool, int, error) {
	columns := make([]bool, wires-first)
	single := 0
	count := 0
	for row := next(); row != nil; row = next() {
		count++
		wire, ok := explicitBooleanRow(row)
		if ok && wire >= first && wire < wires && !columns[wire-first] {
			columns[wire-first] = true
			single++
		}
	}
	if count != constraints {
		return nil, 0, errors.New("R1CS iterator did not expose every equation")
	}
	return columns, single, nil
}

func explicitBooleanRow(row *constraint.R1C) (int, bool) {
	if len(row.O) > 1 || (len(row.O) == 1 && row.O[0].CoeffID() != constraint.CoeffIdZero) {
		return 0, false
	}
	if wire, ok := explicitBooleanWire(row.L, row.R); ok {
		return wire, true
	}
	return explicitBooleanWire(row.R, row.L)
}

func explicitBooleanWire(variable, complement constraint.LinearExpression) (int, bool) {
	if len(variable) != 1 || len(complement) != 2 || variable[0].IsConstant() || variable[0].CoeffID() != constraint.CoeffIdOne {
		return 0, false
	}
	one, minus := complement[0], complement[1]
	if one.CoeffID() != constraint.CoeffIdOne {
		one, minus = minus, one
	}
	wire := variable[0].WireID()
	ok := one.CoeffID() == constraint.CoeffIdOne && (one.IsConstant() || one.WireID() == 0) &&
		!minus.IsConstant() && minus.WireID() == wire && minus.CoeffID() == constraint.CoeffIdMinusOne
	return wire, ok
}

// WithoutRedundantBooleanRows omits x*(1-x)=0 only for a wire whose layout
// contains a single bit. Praxis enforces the Booleanity of that coordinate
// at its own evaluation point. The remaining row equations stay intact.
func (s *RowMeasurement) WithoutRedundantBooleanRows() (*RowMeasurement, error) {
	layout := s
	if layout.booleanWire == nil {
		var err error
		layout, err = s.WithExplicitBooleanWidths()
		if err != nil {
			return nil, err
		}
	}
	filtered := *layout
	filtered.omitBooleanRows = true
	iter := s.source.GetR1CIterator()
	count, remaining := 0, 0
	for row := iter.Next(); row != nil; row = iter.Next() {
		if !filtered.omitsRow(count, row) {
			remaining++
		}
		count++
	}
	if count != s.source.GetNbConstraints() {
		return nil, errors.New("R1CS iterator did not expose every equation")
	}
	filtered.constraints = remaining
	return &filtered, nil
}

func (s *RowMeasurement) omitsRow(index int, row *constraint.R1C) bool {
	if len(s.aliasRows) != 0 && index < len(s.aliasRows) && s.aliasRows[index] {
		return true
	}
	if !s.omitBooleanRows {
		return false
	}
	wire, ok := explicitBooleanRow(row)
	return ok && wire >= len(s.fixed) && wire < s.wires && s.booleanWire[wire-len(s.fixed)]
}

func (s *RowMeasurement) walkRows(visit func(int, *constraint.R1C) error) error {
	iter := s.source.GetR1CIterator()
	count, retained := 0, 0
	for row := iter.Next(); row != nil; row = iter.Next() {
		omitted := s.omitsRow(count, row)
		count++
		if omitted {
			continue
		}
		if retained >= s.constraints {
			return errors.New("R1CS iterator exposed too many retained equations")
		}
		if err := visit(retained, row); err != nil {
			return err
		}
		retained++
	}
	if count != s.source.GetNbConstraints() || retained != s.constraints {
		return errors.New("R1CS iterator did not expose every retained equation")
	}
	return nil
}

// RequireNoExternalCommitments rejects a source with commitment checks delegated
// to the proving backend. Their challenge wires have no binding in the
// row measurement, so those rows cannot serve as a release predicate.
func (s *RowMeasurement) RequireNoExternalCommitments() error {
	if len(s.source.GetCommitments().CommitmentIndexes()) != 0 {
		return errors.New("R1CS rows require external Groth16 commitment checks")
	}
	return nil
}

// Pack converts a solved assignment into consecutive little-endian bit words.
func (s *RowMeasurement) Pack(assignment fr.Vector) ([]byte, error) {
	if len(assignment) != s.wires {
		return nil, errors.New("unexpected field assignment length")
	}
	for i := range s.fixed {
		if assignment[i] != s.fixed[i] {
			return nil, fmt.Errorf("field assignment differs at fixed wire %d", i)
		}
	}
	packed := make([]byte, (s.bits+7)/8)
	if err := s.packSuffix(packed, 0, len(s.fixed), assignment, nil); err != nil {
		return nil, err
	}
	return packed, nil
}

func (s *RowMeasurement) wireWidth(wire int) int {
	if s.booleanWire != nil && s.booleanWire[wire-len(s.fixed)] {
		return 1
	}
	if width, limited := s.inputWidths[wire]; limited {
		return width
	}
	return fr.Bits
}

func (s *RowMeasurement) packSuffix(packed []byte, position, firstWire int, assignment fr.Vector, products map[int]productFactors) error {
	for wire := firstWire; wire < s.wires; wire++ {
		value := assignment[wire]
		if digit, shared := s.inputBits[wire]; shared {
			if value != *new(fr.Element).SetUint64(readFieldBit(assignment[digit.wire], digit.shift)) {
				return fmt.Errorf("field wire %d differs from its linked input bit", wire)
			}
			continue
		}
		if expression, ok := s.aliases[wire]; ok {
			if value != s.linear(expression, assignment) {
				return fmt.Errorf("field wire %d differs from its bit expression", wire)
			}
			continue
		}
		if factors, ok := products[wire]; ok {
			if value != factors.evaluate(s, assignment) {
				return fmt.Errorf("field wire %d differs from its defining product", wire)
			}
			continue
		}
		width := s.wireWidth(wire)
		if !packWord(packed, position, width, value) {
			return fmt.Errorf("field wire %d exceeds its packed width", wire)
		}
		position += width
	}
	return nil
}

// RejectedRow identifies the first unsatisfied equation in iteration order.
type RejectedRow struct{ Index int }

func (e *RejectedRow) Error() string {
	return fmt.Sprintf("unsatisfied Boolean quadratic equation %d", e.Index)
}

// CheckRows evaluates the factored Boolean equations independently of the solver.
func (s *RowMeasurement) CheckRows(packed []byte) error {
	values, err := s.unpack(packed)
	if err != nil {
		return err
	}
	return s.visitSatisfiedRows(values, 0, nil)
}

func (s *RowMeasurement) visitSatisfiedRows(values fr.Vector, firstRow int, visit func(int, fr.Element, fr.Element, fr.Element) error) error {
	return s.walkRows(func(index int, row *constraint.R1C) error {
		left := s.linear(row.L, values)
		right := s.linear(row.R, values)
		out := s.linear(row.O, values)
		var product fr.Element
		if !product.Mul(&left, &right).Equal(&out) {
			return &RejectedRow{Index: firstRow + index}
		}
		if visit != nil {
			return visit(firstRow+index, left, right, out)
		}
		return nil
	})
}

func (s *RowMeasurement) unpack(packed []byte) (fr.Vector, error) {
	if err := checkPackedLength(packed, s.bits); err != nil {
		return nil, err
	}
	values := make(fr.Vector, s.wires)
	copy(values, s.fixed)
	s.unpackSuffix(packed, 0, len(s.fixed), values, nil)
	return values, nil
}

func (s *RowMeasurement) unpackSuffix(packed []byte, position, firstWire int, values fr.Vector, products map[int]productFactors) {
	for wire := firstWire; wire < s.wires; wire++ {
		if digit, shared := s.inputBits[wire]; shared {
			values[wire].SetUint64(readFieldBit(values[digit.wire], digit.shift))
			continue
		}
		if _, ok := s.aliases[wire]; ok {
			continue
		}
		if _, ok := products[wire]; ok {
			continue
		}
		width := s.wireWidth(wire)
		values[wire] = unpackWord(packed, position, width)
		position += width
	}
	for wire, expression := range s.aliases {
		values[wire] = s.linear(expression, values)
	}
}

func (s *RowMeasurement) linear(form constraint.LinearExpression, values fr.Vector) fr.Element {
	return linearValue[fr.Element, *fr.Element](s.source.Coefficients, form, values)
}

type scalarPointer[E any] interface {
	*E
	Add(*E, *E) *E
	Mul(*E, *E) *E
}

func linearValue[E any, P scalarPointer[E]](coefficients []E, form constraint.LinearExpression, values []E) (sum E) {
	for _, term := range form {
		if term.CoeffID() == constraint.CoeffIdZero {
			continue
		}
		coefficient := &coefficients[term.CoeffID()]
		if term.IsConstant() {
			P(&sum).Add(&sum, coefficient)
			continue
		}
		var product E
		P(&product).Mul(coefficient, &values[term.WireID()])
		P(&sum).Add(&sum, &product)
	}
	return sum
}
