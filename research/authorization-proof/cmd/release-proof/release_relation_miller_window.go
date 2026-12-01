package main

import (
	"errors"
	"fmt"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark/frontend"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/directfp"
)

// The leading digit is Q. Two initial doublings supply the 2Q and 4Q
// used to build 5Q and 7Q and their corresponding Miller factors.
var sp1WindowDigits = [65]int8{
	64: 1, 61: 5, 55: -5, 48: -7, 44: 7, 35: 7, 30: 7,
	26: -1, 23: 5, 17: -5, 11: 7, 7: 7, 3: 5,
}

var sp1WindowAdditions = [2][2]int8{{4, 1}, {5, 2}}

type millerWindowPair struct {
	lines     millerLineTable
	additions [len(sp1WindowAdditions)]bn254.LineEvaluationAff
	points    map[int8]bn254.G2Affine
}

type sp1MillerWindow struct {
	variable, fixed millerWindowPair
	splitDigits     bool
}

func buildMillerWindowPair(base bn254.G2Affine) (millerWindowPair, error) {
	pair := millerWindowPair{points: map[int8]bn254.G2Affine{1: base}}
	last := len(sp1WindowDigits) - 1
	state := base
	for i, multiple := range [...]int8{2, 4} {
		line, next, err := millerWindowLine(state, state, true)
		if err != nil {
			return pair, err
		}
		pair.lines[0][last-1-i], state, pair.points[multiple] = line, next, next
	}
	for i, operands := range sp1WindowAdditions {
		line, point, err := millerWindowLine(pair.points[operands[0]], pair.points[operands[1]], false)
		if err != nil {
			return pair, err
		}
		pair.additions[i], pair.points[operands[0]+operands[1]] = line, point
	}
	for i := last - 3; i >= 0; i-- {
		digit := sp1WindowDigits[i]
		if digit == 0 {
			line, next, err := millerWindowLine(state, state, true)
			if err != nil {
				return pair, err
			}
			pair.lines[0][i], state = line, next
			continue
		}
		addend := pair.points[millerDigitMagnitude(digit)]
		if digit < 0 {
			addend.Neg(&addend)
		}
		first, middle, err := millerWindowLine(state, addend, false)
		if err != nil {
			return pair, err
		}
		second, next, err := millerWindowLine(state, middle, false)
		if err != nil {
			return pair, err
		}
		pair.lines[0][i], pair.lines[1][i], state = first, second, next
	}
	return pair, nil
}

func millerWindowLine(left, right bn254.G2Affine, double bool) (bn254.LineEvaluationAff, bn254.G2Affine, error) {
	var numerator, denominator bn254.E2
	if double {
		var xSquared bn254.E2
		xSquared.Square(&left.X)
		numerator.Double(&xSquared).Add(&numerator, &xSquared)
		denominator.Double(&left.Y)
	} else {
		numerator.Sub(&right.Y, &left.Y)
		denominator.Sub(&right.X, &left.X)
	}
	var line bn254.LineEvaluationAff
	var next bn254.G2Affine
	if denominator.IsZero() {
		return line, next, errors.New("windowed Miller line has a zero denominator")
	}
	line.R0.Div(&numerator, &denominator)
	line.R1.Mul(&line.R0, &left.X).Sub(&line.R1, &left.Y)
	if double {
		next.Double(&left)
	} else {
		next.Add(&left, &right)
	}
	return line, next, nil
}

func millerDigitMagnitude(digit int8) int8 {
	if digit < 0 {
		return -digit
	}
	return digit
}

func millerWindowPointWire(multiple int8) string {
	switch multiple {
	case 1:
		return "g2.scaled-axis-base"
	case 2:
		return fmt.Sprintf("g2.state.%d", len(sp1WindowDigits)-2)
	case 4:
		return fmt.Sprintf("g2.state.%d", len(sp1WindowDigits)-3)
	default:
		return fmt.Sprintf("g2.window.%d", multiple)
	}
}

func millerWindowLineWire(multiple int8) string {
	return fmt.Sprintf("g2.window.%d.line", multiple)
}

type directMillerWindowAddition struct {
	Left, Right, After directfp.G2Point
	Line               directfp.MillerLine
}

func (c *directMillerWindowAddition) Define(api frontend.API) error {
	return directfp.AssertCompactG2WindowAddition(api, c.Left, c.Right, c.After, c.Line)
}

func bindMillerWindowAdditions(link *linkedRelease, pair millerWindowPair, scalePoint func(bn254.G2Affine) directfp.G2Point,
	evaluate func(bn254.LineEvaluationAff) directfp.MillerLine) error {
	shape, err := link.compileStage("release-g2-miller-window-addition", &directMillerWindowAddition{})
	if err != nil {
		return err
	}
	for i, operands := range sp1WindowAdditions {
		multiple := operands[0] + operands[1]
		assignment := directMillerWindowAddition{
			Left: scalePoint(pair.points[operands[0]]), Right: scalePoint(pair.points[operands[1]]),
			After: scalePoint(pair.points[multiple]), Line: evaluate(pair.additions[i]),
		}
		if err := link.addStage(fmt.Sprintf("g2-window-%d", multiple), shape, &assignment,
			sharedReleasePort("Left", millerWindowPointWire(operands[0])), sharedReleasePort("Right", millerWindowPointWire(operands[1])),
			sharedReleasePort("After", millerWindowPointWire(multiple)), sharedReleasePort("Line", millerWindowLineWire(multiple))); err != nil {
			return err
		}
	}
	return nil
}

type directMillerWindowProduct struct {
	Left, Right, After directfp.Fp12
	Line               directfp.MillerLine
	Fixed              directfp.FixedMillerLine `gnark:"-"`
	Scale              directfp.MillerScale
	Lead               directfp.Fp2
	AxisWeights        [2]directfp.Fp2
}

func (c *directMillerWindowProduct) Define(api frontend.API) error {
	return directfp.AssertMillerWindowProduct(api, c.Left, c.Right, c.After, c.Scale, c.Line, c.Fixed, c.Lead, c.AxisWeights)
}

type millerWindowAccumulator struct {
	value bn254.E12
	wire  string
}

func bindMillerWindowProducts(link *linkedRelease, scales []millerPointScale, normalization *directMillerNormalization,
	accumulators map[int8]millerWindowAccumulator) error {
	for i, operands := range sp1WindowAdditions {
		multiple := operands[0] + operands[1]
		left, right := accumulators[operands[0]], accumulators[operands[1]]
		fixedLine := link.millerWindow.fixed.additions[i]
		fixed := directfp.FixedMillerLine{R0: fixedFp2(fixedLine.R0), R1: fixedFp2(fixedLine.R1)}
		x, y := scales[0].evaluate(link.millerWindow.variable.additions[i])
		var scaledX, scaledY bn254.E2
		scaledLine := directMillerLine(*scaledX.Mul(&x, &link.variableAxis), *scaledY.Mul(&y, &link.variableAxis))
		var factor, value bn254.E12
		factor.SetOne().MulBy34(&x, &y)
		x, y = scales[1].evaluate(fixedLine)
		factor.MulBy34(&x, &y)
		var lead bn254.E12
		lead.C0.B0 = link.variableAxis
		factor.Mul(&factor, &lead).Conjugate(&factor).Inverse(&factor)
		value.Mul(&left.value, &right.value).Mul(&value, &factor)
		wire := fmt.Sprintf("groth16.miller.window.%d", multiple)
		shape, err := link.compileStage(wire, &directMillerWindowProduct{Fixed: fixed})
		if err != nil {
			return err
		}
		assignment := directMillerWindowProduct{
			Left: directfp.ValueOfFp12(left.value), Right: directfp.ValueOfFp12(right.value), After: directfp.ValueOfFp12(value),
			Line: scaledLine, Fixed: fixed, Scale: normalization.Scales[1], Lead: normalization.AxisLead[0],
			AxisWeights: [2]directfp.Fp2(normalization.AxisWeights),
		}
		if err := link.addStage(wire, shape, &assignment,
			sharedReleasePort("Left", left.wire), sharedReleasePort("Right", right.wire), sharedReleasePort("After", wire),
			sharedReleasePort("Line", millerWindowLineWire(multiple)), sharedReleasePort("Scale", "groth16.scale.1"),
			sharedReleasePort("Lead", "g2.miller-axis"), sharedReleasePort("AxisWeights", "g2.miller-axis-weights")); err != nil {
			return err
		}
		accumulators[multiple] = millerWindowAccumulator{value, wire}
	}
	return nil
}
