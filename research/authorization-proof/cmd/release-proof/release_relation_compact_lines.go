package main

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/constraint"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/directfp"
)

type directG2MillerAxis struct {
	Scale                 directfp.Limbs
	Lead, EndX            directfp.Fp2
	Base, End, ScaledBase  directfp.G2Point
	Last                  directfp.MillerLine
}

func (c *directG2MillerAxis) Define(api frontend.API) error {
	return directfp.AssertMillerG2Axis(api, c.Scale, c.Lead, c.Base, c.End, c.ScaledBase, c.EndX, c.Last)
}

type directCompactG2Line struct {
	BeforeX, AfterX directfp.Fp2
	Previous       directfp.MillerLine
	Lines          []directfp.MillerLine
	Addend         []directfp.G2Point
	AfterY         []directfp.Fp2
	Digit          int8 `gnark:"-"`
}

func (c *directCompactG2Line) Define(api frontend.API) error {
	if c.Digit == 0 {
		if len(c.AfterY) != 0 {
			after := directfp.G2Point{X: c.AfterX, Y: c.AfterY[0]}
			return directfp.AssertCompactG2DoublePoint(api, c.BeforeX, after, c.Previous, c.Lines[0])
		}
		return directfp.AssertCompactG2DoubleLine(api, c.BeforeX, c.AfterX, c.Previous, c.Lines[0])
	}
	return directfp.AssertCompactG2DoubleAddLines(api, c.BeforeX, c.AfterX, c.Addend[0], c.Digit, c.Previous,
		[2]directfp.MillerLine{c.Lines[0], c.Lines[1]})
}

// A nonzero Fp element has an Fp2 square root on one of the two axes.
// Since p=3 mod 4, exactly one of a and -a has a real square root.
func millerAxisRoot(intercept fp.Element) (bn254.E2, error) {
	if intercept.IsZero() {
		return bn254.E2{}, errors.New("the variable Miller intercept scale is zero")
	}
	var a fp.Element
	a.Inverse(&intercept)
	var lead bn254.E2
	if lead.A0.Sqrt(&a) != nil {
		return lead, nil
	}
	lead.A0.SetZero()
	a.Neg(&a)
	if lead.A1.Sqrt(&a) == nil {
		return bn254.E2{}, errors.New("the variable Miller axis has no square root")
	}
	return lead, nil
}

func bindCompactVariableMillerPrefix(base bn254.G2Affine, scale millerPointScale, xScale, yScale, intercept fp.Element,
	table millerLineTable, link *linkedRelease) (bn254.G2Affine, error) {
	lead, err := millerAxisRoot(intercept)
	if err != nil {
		return bn254.G2Affine{}, err
	}
	link.variableAxis = lead
	var e2, e3 bn254.E2
	e2.Square(&lead)
	e3.Mul(&e2, &lead)
	legacyPoint := func(q bn254.G2Affine) bn254.G2Affine {
		q.X.MulByElement(&q.X, &xScale)
		q.Y.MulByElement(&q.Y, &yScale)
		return q
	}
	scalePoint := func(q bn254.G2Affine) directfp.G2Point {
		q = legacyPoint(q)
		q.X.Mul(&q.X, &e2)
		q.Y.Mul(&q.Y, &e3)
		return directG2Point(q)
	}
	evaluate := func(line bn254.LineEvaluationAff) directfp.MillerLine {
		c3, c4 := scale.evaluate(line)
		return directMillerLine(*c3.Mul(&c3, &lead), *c4.Mul(&c4, &lead))
	}
	var shapes [3]constraint.ConstraintSystem
	for _, digit := range [...]int8{-1, 0, 1} {
		shape := &directCompactG2Line{Digit: digit, Lines: make([]directfp.MillerLine, 1)}
		if digit != 0 {
			shape.Lines = make([]directfp.MillerLine, 2)
			shape.Addend = make([]directfp.G2Point, 1)
		}
		shapes[digit+1], err = link.compileStage(fmt.Sprintf("release-compact-g2-line-%d", digit), shape)
		if err != nil {
			return bn254.G2Affine{}, err
		}
	}
	digits := bn254.LoopCounter[:]
	var doublingWithY constraint.ConstraintSystem
	if window := link.millerWindow; window != nil {
		digits, table = window.schedule.digits[:], window.variable.lines
		doublingWithY, err = link.compileStage("release-compact-g2-window-double", &directCompactG2Line{
			Lines: make([]directfp.MillerLine, 1), AfterY: make([]directfp.Fp2, 1),
		})
		if err != nil {
			return bn254.G2Affine{}, err
		}
		if err := bindMillerWindowAdditions(link, window.variable, scalePoint, evaluate); err != nil {
			return bn254.G2Affine{}, err
		}
	}
	const baseWire = "g2.scaled-axis-base"
	var negBase bn254.G2Affine
	negBase.Neg(&base)
	scaledBase := scalePoint(base)
	state := base
	stateX, stateWire := scaledBase.X, baseWire+"_X"
	previous := directfp.MillerLine{C3: directfp.ValueOfFp2(bn254.E2{}), C4: scaledBase.Y}
	previousPorts := []releasePort{fixedReleasePort("Previous_C3"), sharedReleasePort("Previous_C4", baseWire+"_Y")}
	var previousLineWire string
	checkedDouble, checkedAdd := false, false
	for i := len(digits) - 2; i >= 0; i-- {
		digit := digits[i]
		sign := digit
		state.Double(&state)
		assignment := directCompactG2Line{
			BeforeX: stateX, Previous: previous,
			Lines: []directfp.MillerLine{evaluate(table[0][i])}, Digit: digit,
		}
		afterWire := fmt.Sprintf("g2.state.%d_X", i)
		ports := []releasePort{sharedReleasePort("BeforeX", stateWire), sharedReleasePort("AfterX", afterWire),
			sharedReleasePort("Lines_0", variableLineWire(i, 0))}
		ports = append(ports, previousPorts...)
		lastLine := 0
		if digit != 0 {
			addend, port, assigned := base, baseWire, scaledBase
			if window := link.millerWindow; window != nil {
				magnitude := millerDigitMagnitude(digit)
				addend, port = window.variable.points[magnitude], millerWindowPointWire(magnitude)
				assigned = scalePoint(addend)
				if digit < 0 {
					addend.Neg(&addend)
				}
				sign = digit / magnitude
			} else if digit == -1 {
				addend = negBase
			}
			state.Add(&state, &addend)
			assignment.Addend = []directfp.G2Point{assigned}
			assignment.Lines = append(assignment.Lines, evaluate(table[1][i]))
			ports = append(ports, sharedReleasePort("Lines_1", variableLineWire(i, 1)), sharedReleasePort("Addend_0", port))
			lastLine = 1
		}
		point := scalePoint(state)
		assignment.AfterX = point.X
		stage := shapes[sign+1]
		if doublingWithY != nil && i >= len(digits)-3 {
			assignment.AfterY = []directfp.Fp2{point.Y}
			ports = append(ports, sharedReleasePort("AfterY_0", fmt.Sprintf("g2.state.%d_Y", i)))
			stage = doublingWithY
		}
		if err := link.addStage(fmt.Sprintf("variable-line-%d", i), stage, &assignment, ports...); err != nil {
			return bn254.G2Affine{}, err
		}
		check := &checkedDouble
		if digit != 0 {
			check = &checkedAdd
		}
		if !link.publicOnly && !*check {
			original := assignment.Lines[lastLine].C4.A0[0]
			assignment.Lines[lastLine].C4.A0[0] = original.(uint64) ^ 1
			var rejected *bn254cs.UnsatisfiedConstraintError
			if err := solveReleaseRelation(stage, &assignment); !errors.As(err, &rejected) {
				return bn254.G2Affine{}, fmt.Errorf("compact G2 digit %d must reject a changed intercept: %v", i, err)
			}
			assignment.Lines[lastLine].C4.A0[0] = original
			*check = true
		}
		stateX, stateWire = assignment.AfterX, afterWire
		previous, previousLineWire = assignment.Lines[lastLine], variableLineWire(i, lastLine)
		previousPorts = []releasePort{sharedReleasePort("Previous", previousLineWire)}
	}
	axis, err := link.compileStage("release-g2-miller-axis", &directG2MillerAxis{})
	if err != nil {
		return bn254.G2Affine{}, err
	}
	if err := link.addStage("g2-axis", axis, &directG2MillerAxis{
		Scale: baseFieldLimbs(intercept.BigInt(new(big.Int))), Lead: directfp.ValueOfFp2(lead),
		Base: directG2Point(legacyPoint(base)), End: directG2Point(legacyPoint(state)),
		ScaledBase: scaledBase, EndX: stateX, Last: previous,
	}, sharedReleasePort("Scale", "g2.intercept-scale"), sharedReleasePort("Lead", "g2.miller-axis"),
		sharedReleasePort("Base", "g2.scaled-base"), sharedReleasePort("End", "g2.scaled-loop"),
		sharedReleasePort("ScaledBase", baseWire), sharedReleasePort("EndX", stateWire), sharedReleasePort("Last", previousLineWire)); err != nil {
		return bn254.G2Affine{}, err
	}
	return state, nil
}
