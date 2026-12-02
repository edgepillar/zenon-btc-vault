package main

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/frontend"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/directfp"
)

type millerWindowSchedule struct {
	digits    [65]int8
	additions [][2]int8
}

// The leading digit is Q. Two initial doublings supply the 2Q and 4Q
// used to build 5Q and 7Q and their corresponding Miller factors.
var sp1WindowSchedule = millerWindowSchedule{
	digits: [65]int8{
		64: 1, 61: 5, 55: -5, 48: -7, 44: 7, 35: 7, 30: 7,
		26: -1, 23: 5, 17: -5, 11: 7, 7: 7, 3: 5,
	},
	additions: [][2]int8{{4, 1}, {5, 2}},
}

type millerWindowPair struct {
	lines     millerLineTable
	additions []bn254.LineEvaluationAff
	points    map[int8]bn254.G2Affine
}

type sp1MillerWindow struct {
	variable, fixed millerWindowPair
	schedule        *millerWindowSchedule
	digits          directfp.MillerDigits
	unitResidue     bool
}

func buildMillerWindowPair(base bn254.G2Affine, schedule *millerWindowSchedule) (millerWindowPair, error) {
	pair := millerWindowPair{
		points:    map[int8]bn254.G2Affine{1: base},
		additions: make([]bn254.LineEvaluationAff, len(schedule.additions)),
	}
	last := len(schedule.digits) - 1
	state := base
	for i, multiple := range [...]int8{2, 4} {
		line, next, err := millerWindowLine(state, state, true)
		if err != nil {
			return pair, err
		}
		pair.lines[0][last-1-i], state, pair.points[multiple] = line, next, next
	}
	for i, operands := range schedule.additions {
		line, point, err := millerWindowLine(pair.points[operands[0]], pair.points[operands[1]], false)
		if err != nil {
			return pair, err
		}
		pair.additions[i], pair.points[operands[0]+operands[1]] = line, point
	}
	for i := last - 3; i >= 0; i-- {
		digit := schedule.digits[i]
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
		return fmt.Sprintf("g2.state.%d", len(sp1WindowSchedule.digits)-2)
	case 4:
		return fmt.Sprintf("g2.state.%d", len(sp1WindowSchedule.digits)-3)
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
	for i, operands := range link.millerWindow.schedule.additions {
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

func (w *sp1MillerWindow) productLine(index int, scales []millerPointScale, axis bn254.E2) (bn254.E12, bn254.E2, bn254.E2) {
	x, y := scales[0].evaluate(w.variable.additions[index])
	fixedX, fixedY := scales[1].evaluate(w.fixed.additions[index])
	var factor, lead bn254.E12
	lead.C0.B0 = axis
	factor.SetOne().MulBy34(&x, &y)
	factor.MulBy34(&fixedX, &fixedY)
	factor.Mul(&factor, &lead).Conjugate(&factor).Inverse(&factor)
	return factor, *x.Mul(&x, &axis), *y.Mul(&y, &axis)
}

func (w *sp1MillerWindow) normalizeResidue(inverse, fixed bn254.E12, tables []millerLineTable, scales []millerPointScale, axis *bn254.E2) (bn254.E12, error) {
	table := map[int8]bn254.E12{1: inverse}
	work := inverse
	last := len(w.schedule.digits) - 1
	// Scaling the starting inverse by s in Fp6* scales a table entry
	// for d by s^d. Both signs divide by that same power because
	// conjugation fixes s. The tail leaves the scale unchanged.
	degree := big.NewInt(1)
	var digitDegree big.Int
	for round := last - 1; round >= 0; round-- {
		if round == last-3 {
			for i, operands := range w.schedule.additions {
				left, right := table[operands[0]], table[operands[1]]
				factor, _, _ := w.productLine(i, scales, *axis)
				var result bn254.E12
				result.Mul(&left, &right).Mul(&result, &factor)
				table[operands[0]+operands[1]] = result
			}
		}
		digit := w.schedule.digits[round]
		magnitude := millerDigitMagnitude(digit)
		degree.Lsh(degree, 1).Sub(degree, digitDegree.SetInt64(int64(magnitude)))
		var residue *bn254.E12
		lineCount := 1
		if digit != 0 {
			factor := table[magnitude]
			if digit < 0 {
				factor.Conjugate(&factor)
			}
			residue = &factor
			lineCount = 2
		}
		work, _ = fusedMillerTransition(work, millerRoundFactors(tables, scales, round, lineCount, axis), residue, true)
		if round >= last-2 {
			table[1<<(last-round)] = work
		}
	}
	work, _ = fusedMillerTransition(work, millerRoundFactors(tables, scales, -1, 2, axis), nil, false)
	correction := millerResidueCorrection(work, inverse, fixed)
	if correction.IsZero() || !correction.C1.IsZero() {
		return bn254.E12{}, errors.New("the unscaled window correction is outside Fp6*")
	}
	p := fp.Modulus()
	degree.Add(degree, new(big.Int).Exp(p, big.NewInt(3), nil))
	degree.Sub(degree, new(big.Int).Mul(p, p)).Add(degree, p)
	order := new(big.Int).Exp(p, big.NewInt(6), nil)
	order.Sub(order, big.NewInt(1))
	power := new(big.Int).ModInverse(degree, order)
	if power == nil {
		return bn254.E12{}, errors.New("the window correction scale is not invertible modulo p^6-1")
	}
	// This scale makes the terminal correction one. It preserves the
	// original pairing relation in the quotient by Fp6*.
	power.Neg(power).Mod(power, order)
	var scale bn254.E12
	scale.Exp(correction, power)
	return *inverse.Mul(&inverse, &scale), nil
}

func bindMillerWindowProducts(link *linkedRelease, scales []millerPointScale, normalization *directMillerNormalization,
	accumulators map[int8]millerWindowAccumulator) error {
	for i, operands := range link.millerWindow.schedule.additions {
		multiple := operands[0] + operands[1]
		left, right := accumulators[operands[0]], accumulators[operands[1]]
		fixedLine := link.millerWindow.fixed.additions[i]
		fixed := directfp.FixedMillerLine{R0: fixedFp2(fixedLine.R0), R1: fixedFp2(fixedLine.R1)}
		factor, scaledX, scaledY := link.millerWindow.productLine(i, scales, link.variableAxis)
		scaledLine := directMillerLine(scaledX, scaledY)
		var value bn254.E12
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
