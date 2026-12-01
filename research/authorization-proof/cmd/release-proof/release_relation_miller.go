package main

import (
	"errors"
	"fmt"
	"math/big"
	"slices"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/directfp"
)

type directMillerNormalization struct {
	Points      []directG1Membership
	Scales      []directfp.MillerScale
	FixedPowers []directfp.MillerScalePowers
	Shifted     [][5]directfp.MillerShiftedScale
	AxisLead    []directfp.Fp2
	AxisWeights []directfp.Fp2
}

func (c *directMillerNormalization) Define(api frontend.API) error {
	for i, point := range c.Points {
		if err := directfp.AssertFiniteG1(api, point.X, point.Y, point.Curve); err != nil {
			return err
		}
		if err := directfp.AssertMillerNormalization(api, point.X, point.Y, c.Scales[i]); err != nil {
			return err
		}
	}
	for i, powers := range c.FixedPowers {
		scale := c.Scales[len(c.Scales)-len(c.FixedPowers)+i]
		if err := directfp.AssertMillerScalePowers(api, scale, powers); err != nil {
			return err
		}
		if len(c.Shifted) != 0 {
			if err := directfp.AssertMillerShiftedScales(api, scale, powers, c.Shifted[i][:]); err != nil {
				return err
			}
		}
	}
	if len(c.AxisLead) != 0 {
		return directfp.AssertMillerAxisScales(api, c.AxisLead[0], c.Scales[len(c.Scales)-1], [2]directfp.Fp2(c.AxisWeights))
	}
	return nil
}

type directMillerStep struct {
	Before, After directfp.Fp12
	Square        bool                           `gnark:"-"`
	LinkedInputs  bool                           `gnark:"-"`
	FoldFixed     bool                           `gnark:"-"`
	NegativeResidue bool                         `gnark:"-"`
	SplitDigits     bool                         `gnark:"-"`
	Lines         []directfp.MillerLine          `gnark:",public"`
	FixedLines    []directfp.FixedMillerLine     `gnark:"-"`
	FixedPairs    []directfp.FixedMillerLinePair
	Scales        []directfp.MillerScale
	Shifted       [][]directfp.MillerShiftedScale
	ResidueFactor []directfp.Fp12
	Middle        []directfp.Fp12
	AxisLead      []directfp.Fp2
	AxisWeights   []directfp.Fp2
}

func (c *directMillerStep) Define(api frontend.API) error {
	var residue *directfp.Fp12
	if len(c.ResidueFactor) > 0 {
		residue = &c.ResidueFactor[0]
	}
	return directfp.AssertMillerStep(api, c.Before, c.After, c.Square, c.Scales, c.Lines, c.FixedLines, c.FixedPairs, c.Shifted,
		residue, c.Middle, c.AxisLead, c.AxisWeights, c.LinkedInputs, c.FoldFixed, c.NegativeResidue, c.SplitDigits)
}

type millerLineTable = [2][len(bn254.LoopCounter)]bn254.LineEvaluationAff

func fixedFp2(value bn254.E2) [2]directfp.MillerCoefficient {
	return [2]directfp.MillerCoefficient{directfp.ValueOfMillerCoefficient(value.A0), directfp.ValueOfMillerCoefficient(value.A1)}
}

// Multiplying the key lines before evaluation leaves five powers of w.
// Their scale factors are y^2, x, x^2, y and xy respectively, where x
// and y denote the two checked G1 scales. The constant one is added in-circuit.
func fixedMillerPairCoefficients(a, b bn254.LineEvaluationAff) [5][2]directfp.MillerCoefficient {
	var coefficients [5]bn254.E2
	var cross, nonresidue bn254.E2
	nonresidue.A0.SetUint64(9)
	nonresidue.A1.SetOne()
	coefficients[0].Mul(&a.R1, &b.R1).Mul(&coefficients[0], &nonresidue)
	coefficients[1].Add(&a.R0, &b.R0)
	coefficients[2].Mul(&a.R0, &b.R0)
	coefficients[3].Add(&a.R1, &b.R1)
	coefficients[4].Mul(&a.R0, &b.R1).Add(&coefficients[4], cross.Mul(&a.R1, &b.R0))
	var result [5][2]directfp.MillerCoefficient
	for i, coefficient := range coefficients {
		result[i] = fixedFp2(coefficient)
	}
	return result
}

// The circuit fuses two operations by moving a conjugate across a
// product equality. Its witness therefore divides by that conjugate.
func fusedMillerTransition(before bn254.E12, factors []bn254.E12, residue *bn254.E12, square bool) (bn254.E12, []directfp.Fp12) {
	work := before
	divideByConjugate := func(factor bn254.E12) {
		var divisor bn254.E12
		divisor.Conjugate(&factor).Inverse(&divisor)
		work.Mul(&work, &divisor)
	}
	var middle []directfp.Fp12
	if square {
		work.Square(&work)
		if residue != nil {
			divideByConjugate(*residue)
		} else {
			divideByConjugate(factors[0])
			factors = factors[1:]
		}
		if len(factors) != 0 {
			middle = []directfp.Fp12{directfp.ValueOfFp12(work)}
		}
	}
	for i, factor := range factors {
		if len(factors) > 1 && i == len(factors)-1 {
			divideByConjugate(factor)
		} else {
			work.Mul(&work, &factor)
		}
	}
	return work, middle
}

func millerRoundFactors(tables []millerLineTable, scales []millerPointScale, round, lineCount int, axis *bn254.E2) []bn254.E12 {
	factors := make([]bn254.E12, (len(tables)*lineCount+1)/2)
	for i := range factors {
		factors[i].SetOne()
	}
	for pair, table := range tables {
		for index := range lineCount {
			position, lineIndex := round, index
			if round < 0 {
				position, lineIndex = len(table[0])-1, 1-index
			}
			x, y := scales[pair].evaluate(table[lineIndex][position])
			factors[(pair*lineCount+index)/2].MulBy34(&x, &y)
		}
	}
	if axis != nil && round >= 0 {
		// The compact pair equals the native pair times a subfield factor.
		var lead bn254.E12
		lead.C0.B0 = *axis
		factors[0].Mul(&factors[0], &lead)
	}
	return factors
}

func bindDirectPedersen(cert *releaseCertificate, link *linkedRelease) error {
	points := []bn254.G1Affine{cert.proof.Commitments[0], cert.proof.CommitmentPok}
	pedersen := cert.key.CommitmentKeys[0]
	tables := []millerLineTable{bn254.PrecomputeLines(pedersen.GSigmaNeg), bn254.PrecomputeLines(pedersen.G)}
	return bindMillerProduct("pedersen", points, tables, nil, []string{"proof.commitment", "proof.commitmentPok"}, link)
}

func bindDirectGroth16(cert *releaseCertificate, scalars [3]fr.Element, link *linkedRelease) error {
	points, twists, err := releasePairingPoints(cert, scalars)
	if err != nil {
		return err
	}
	if err := bindReleaseLinear(cert, scalars[2], points[2], link); err != nil {
		return err
	}
	// Both inputs to the fourth term come from the pinned verifying key.
	fixed, err := bn254.MillerLoopFixedQ(points[3:], []millerLineTable{bn254.PrecomputeLines(twists[3])})
	if err != nil {
		return err
	}
	variable, err := bindVariableMillerLines(twists[0], points[0], link)
	if err != nil {
		return err
	}
	tables := []millerLineTable{variable, bn254.PrecomputeLines(twists[1]), bn254.PrecomputeLines(twists[2])}
	return bindMillerProduct("groth16", points[:3], tables, &fixed, []string{"proof.A", "proof.Krs", "groth16.linear"}, link)
}

func bindMillerProduct(kind string, points []bn254.G1Affine, tables []millerLineTable, fixed *bn254.E12,
	pointWires []string, link *linkedRelease) error {
	if len(points) == 0 || len(points) != len(tables) || len(points) != len(pointWires) {
		return errors.New("missing Miller normalization point bindings")
	}
	publicOnly := link != nil && link.publicOnly
	foldFixed := kind == "groth16" && link != nil && link.foldFixedLines
	// The native fixed-Q implementation modifies the line tables in place.
	native, err := bn254.MillerLoopFixedQ(points, slices.Clone(tables))
	if err != nil {
		return err
	}
	unshiftedProduct := native
	if fixed != nil {
		unshiftedProduct.Mul(&unshiftedProduct, fixed)
	}
	var residue millerResidueWitness
	if publicOnly {
		residue.inverse.SetOne()
		residue.root.SetOne()
		residue.correction.SetOne()
	} else {
		gt := bn254.FinalExponentiation(&unshiftedProduct)
		if !gt.IsOne() {
			return fmt.Errorf("the retained %s pairing did not verify", kind)
		}
		residue, err = prepareMillerResidueWitness(unshiftedProduct)
		if err != nil {
			return err
		}
	}
	inverseWire, rootWire := kind+".residue.inverse", kind+".residue.root"
	if !foldFixed {
		inverse, err := link.compileStage("release-"+kind+"-residue-inverse", &directTargetMultiplication{})
		if err != nil {
			return err
		}
		var unit bn254.E12
		unit.SetOne()
		if err := link.bindStage(kind+"-residue-inverse", inverse, &directTargetMultiplication{
			Left: directfp.ValueOfFp12(residue.inverse), Right: directfp.ValueOfFp12(residue.root), Product: directfp.ValueOfFp12(unit),
		}, sharedReleasePort("Left", inverseWire), sharedReleasePort("Right", rootWire), fixedReleasePort("Product")); err != nil {
			return err
		}
	}
	scales := make([]millerPointScale, len(points))
	fixedStart := 0
	if kind == "groth16" {
		fixedStart = 1 // The first line table comes from the variable proof point.
	}
	normalization := directMillerNormalization{
		Points: make([]directG1Membership, len(points)), Scales: make([]directfp.MillerScale, len(points)),
		FixedPowers: make([]directfp.MillerScalePowers, len(points)-fixedStart),
	}
	if !foldFixed {
		normalization.Shifted = make([][5]directfp.MillerShiftedScale, len(points)-fixedStart)
	}
	for i, point := range points {
		scale := millerScaleOf(point)
		scales[i] = scale
		normalization.Points[i] = *directG1Assignment(point)
		normalization.Scales[i] = directfp.MillerScale{
			NegXOverY: baseFieldLimbs(scale.negXOverY.BigInt(new(big.Int))),
			YInverse:  baseFieldLimbs(scale.yInverse.BigInt(new(big.Int))),
		}
		if i >= fixedStart {
			var xx, yy, xy fp.Element
			normalization.FixedPowers[i-fixedStart] = directfp.MillerScalePowers{
				XSquared: baseFieldLimbs(xx.Square(&scale.negXOverY).BigInt(new(big.Int))),
				YSquared: baseFieldLimbs(yy.Square(&scale.yInverse).BigInt(new(big.Int))),
				XY:       baseFieldLimbs(xy.Mul(&scale.negXOverY, &scale.yInverse).BigInt(new(big.Int))),
			}
			if !foldFixed {
				for j, value := range [5]fp.Element{scale.negXOverY, scale.yInverse, xx, yy, xy} {
					normalization.Shifted[i-fixedStart][j] = directfp.ValueOfMillerShiftedScale(value)
				}
			}
		}
	}
	if foldFixed {
		if len(scales) != 2 || link.variableAxis.IsZero() {
			return errors.New("compact Miller axis requires the bound variable and fixed pairings")
		}
		var scaledX, scaledY bn254.E2
		scaledX.MulByElement(&link.variableAxis, &scales[1].negXOverY)
		scaledY.MulByElement(&link.variableAxis, &scales[1].yInverse)
		normalization.AxisLead = []directfp.Fp2{directfp.ValueOfFp2(link.variableAxis)}
		normalization.AxisWeights = []directfp.Fp2{directfp.ValueOfFp2(scaledX), directfp.ValueOfFp2(scaledY)}
	}
	normalize, err := link.compileStage("release-"+kind+"-line-normalization", &directMillerNormalization{
		Points: make([]directG1Membership, len(points)), Scales: make([]directfp.MillerScale, len(points)),
		FixedPowers: make([]directfp.MillerScalePowers, len(normalization.FixedPowers)),
		Shifted: make([][5]directfp.MillerShiftedScale, len(normalization.Shifted)),
		AxisLead: make([]directfp.Fp2, len(normalization.AxisLead)), AxisWeights: make([]directfp.Fp2, len(normalization.AxisWeights)),
	})
	if err != nil {
		return err
	}
	normalizationPorts := make([]releasePort, 0, 4*len(pointWires))
	for i, pointWire := range pointWires {
		local := fmt.Sprintf("Points_%d", i)
		normalizationPorts = append(normalizationPorts,
			sharedReleasePort(local+"_X", pointWire+"_X"), sharedReleasePort(local+"_Y", pointWire+"_Y"),
			sharedReleasePort(local+"_Curve", kind+".curve."+local),
			sharedReleasePort(fmt.Sprintf("Scales_%d", i), fmt.Sprintf("%s.scale.%d", kind, i)))
	}
	for i := range normalization.FixedPowers {
		normalizationPorts = append(normalizationPorts,
			sharedReleasePort(fmt.Sprintf("FixedPowers_%d", i), fmt.Sprintf("%s.fixed-scale.%d", kind, i)))
		if !foldFixed {
			normalizationPorts = append(normalizationPorts,
				sharedReleasePort(fmt.Sprintf("Shifted_%d", i), fmt.Sprintf("%s.fixed-shifts.%d", kind, i)))
		}
	}
	if foldFixed {
		normalizationPorts = append(normalizationPorts, sharedReleasePort("AxisLead_0", "g2.miller-axis"),
			sharedReleasePort("AxisWeights", "g2.miller-axis-weights"))
	}
	if err := link.bindStage(kind+"-normalization", normalize, &normalization, normalizationPorts...); err != nil {
		return err
	}
	if !publicOnly {
		changedScale := normalization
		changedScale.Scales = slices.Clone(normalization.Scales)
		changedScale.Scales[0].YInverse[0] = changedScale.Scales[0].YInverse[0].(uint64) ^ 1
		if err := solveReleaseRelation(normalize, &changedScale); err == nil {
			return errors.New("the normalization circuit accepted a changed inverse")
		}
		if len(normalization.FixedPowers) > 0 {
			changed := normalization
			changed.FixedPowers = slices.Clone(normalization.FixedPowers)
			changed.FixedPowers[0].XY[0] = changed.FixedPowers[0].XY[0].(uint64) ^ 1
			var rejected *bn254cs.UnsatisfiedConstraintError
			if err := solveReleaseRelation(normalize, &changed); !errors.As(err, &rejected) {
				return fmt.Errorf("the normalization circuit must refuse the changed scale product: %v", err)
			}
			if !foldFixed {
				changed = normalization
				changed.Shifted = slices.Clone(normalization.Shifted)
				shift := &changed.Shifted[0][0].Quotient[0]
				*shift = (*shift).(uint64) ^ 1
				if err := solveReleaseRelation(normalize, &changed); !errors.As(err, &rejected) {
					return fmt.Errorf("the normalization circuit must refuse a changed shifted scale: %v", err)
				}
			}
		}
	}

	// The links use the checked inverse/root for the initial accumulator
	// and residue factors, previous canonical outputs for later rounds,
	// checked G1 scales and G2 line outputs, or fixed key line constants.
	compileStep := func(round int, assignment *directMillerStep) (constraint.ConstraintSystem, error) {
		shifted := make([][]directfp.MillerShiftedScale, len(assignment.Shifted))
		for i := range shifted {
			shifted[i] = make([]directfp.MillerShiftedScale, len(assignment.Shifted[i]))
		}
		// Compile verifying-key coefficients as literals so the collapsed
		// shifts stay linear in the shared quotient and remainder.
		fixedPairs := make([]directfp.FixedMillerLinePair, len(assignment.FixedPairs))
		for i, pair := range assignment.FixedPairs {
			fixedPairs[i].Coefficients = pair.Coefficients
		}
		return link.compileStage(fmt.Sprintf("release-%s-miller-%d", kind, round), &directMillerStep{
			Square:        round >= 0,
			LinkedInputs:  link != nil,
			FoldFixed:     foldFixed,
			NegativeResidue: assignment.NegativeResidue,
			SplitDigits:     assignment.SplitDigits,
			ResidueFactor: make([]directfp.Fp12, len(assignment.ResidueFactor)),
			Lines:         make([]directfp.MillerLine, len(assignment.Lines)),
			Scales:        make([]directfp.MillerScale, len(assignment.Scales)),
			Shifted:       shifted,
			FixedLines:    assignment.FixedLines,
			FixedPairs:    fixedPairs,
			Middle:        make([]directfp.Fp12, len(assignment.Middle)),
			AxisLead:      make([]directfp.Fp2, len(assignment.AxisLead)),
			AxisWeights:   make([]directfp.Fp2, len(assignment.AxisWeights)),
		})
	}
	solveStep := func(cs constraint.ConstraintSystem, step *directMillerStep) (witness.Witness, any, error) {
		w, err := frontend.NewWitness(step, ecc.BN254.ScalarField())
		if err != nil {
			return nil, nil, err
		}
		result, err := cs.Solve(w)
		return w, result, err
	}

	digits := bn254.LoopCounter[:]
	tailPosition := len(digits) - 1
	var axis *bn254.E2
	if foldFixed {
		axis = &link.variableAxis
	}
	unitResidue := false
	var windowAccumulators map[int8]millerWindowAccumulator
	if link != nil && link.millerWindow != nil {
		if !foldFixed || len(tables) != 2 {
			return errors.New("the Miller window requires the two linked SP1 pairings")
		}
		window := link.millerWindow
		windowTables := []millerLineTable{window.variable.lines, window.fixed.lines}
		for i, table := range tables {
			for j := range table {
				windowTables[i][j][tailPosition] = table[j][tailPosition]
			}
		}
		tables, digits = windowTables, sp1WindowDigits[:]
		unitResidue = window.unitResidue
		if unitResidue && !publicOnly {
			if fixed == nil || fixed.IsZero() {
				return errors.New("the unit residue requires a finite fixed factor")
			}
			residue.inverse, err = window.normalizeResidue(residue.inverse, *fixed, tables, scales, axis)
			if err != nil {
				return err
			}
		}
		windowAccumulators = map[int8]millerWindowAccumulator{1: {residue.inverse, inverseWire}}
	}
	last := len(digits) - 1
	if digits[last] != 1 {
		return errors.New("the Miller loop must start with one inverse-root factor")
	}
	accumulator := residue.inverse
	var finalStep directMillerStep
	var finalSource constraint.ConstraintSystem
	beforePort := sharedReleasePort("Before", inverseWire)
	for round := last - 1; round >= -1; round-- {
		if windowAccumulators != nil && round == last-3 {
			if err := bindMillerWindowProducts(link, scales, &normalization, windowAccumulators); err != nil {
				return err
			}
		}
		lineCount := 2
		var digit int8
		if round >= 0 {
			digit = digits[round]
			if digit == 0 {
				lineCount = 1
			}
		}
		step := directMillerStep{
			Before: directfp.ValueOfFp12(accumulator), Scales: normalization.Scales[fixedStart:], FoldFixed: foldFixed,
		}
		if windowAccumulators != nil {
			step.SplitDigits = link.millerWindow.splitDigits
		}
		resultWire := fmt.Sprintf("%s.miller.%d", kind, round)
		if round == -1 {
			resultWire = kind + ".miller.result"
		}
		ports := []releasePort{beforePort, sharedReleasePort("After", resultWire)}
		rescaled := foldFixed && round >= 0
		if rescaled {
			step.AxisLead = normalization.AxisLead
			ports = append(ports, sharedReleasePort("AxisLead_0", "g2.miller-axis"))
			if digit == 0 {
				step.AxisWeights = normalization.AxisWeights
				ports = append(ports, sharedReleasePort("AxisWeights", "g2.miller-axis-weights"))
			}
		}
		var residueFactor *bn254.E12
		if digit != 0 {
			factor, factorWire := residue.inverse, inverseWire
			step.NegativeResidue = digit < 0 && foldFixed
			if windowAccumulators != nil {
				entry, ok := windowAccumulators[millerDigitMagnitude(digit)]
				if !ok {
					return errors.New("missing Miller window accumulator")
				}
				factor, factorWire = entry.value, entry.wire
			}
			if digit == -1 && !foldFixed {
				factor, factorWire = residue.root, rootWire
			}
			step.ResidueFactor = []directfp.Fp12{directfp.ValueOfFp12(factor)}
			ports = append(ports, sharedReleasePort("ResidueFactor_0", factorWire))
			if step.NegativeResidue {
				factor.Conjugate(&factor)
			}
			residueFactor = &factor
		}
		for pair := range tables {
			useFixedPair := lineCount == 2 && pair >= fixedStart
			if pair >= fixedStart {
				i := pair - fixedStart
				ports = append(ports,
					sharedReleasePort(fmt.Sprintf("Scales_%d", i), fmt.Sprintf("%s.scale.%d", kind, pair)))
				if !foldFixed {
					shifts := normalization.Shifted[i][:]
					if !useFixedPair {
						shifts = shifts[:2]
					}
					step.Shifted = append(step.Shifted, shifts)
					ports = append(ports,
						sharedReleasePort(fmt.Sprintf("Shifted_%d", i), fmt.Sprintf("%s.fixed-shifts.%d", kind, i)))
				}
			}
			var pairLines [2]bn254.LineEvaluationAff
			for i := range lineCount {
				position, index := round, i
				if round == -1 {
					position, index = tailPosition, 1-i
				}
				line := tables[pair][index][position]
				pairLines[i] = line
				if pair < fixedStart {
					c3, c4 := scales[pair].evaluate(line)
					field := fmt.Sprintf("Lines_%d", len(step.Lines))
					ports = append(ports, sharedReleasePort(field, variableLineWire(position, index)))
					if rescaled {
						var x, y bn254.E2
						step.Lines = append(step.Lines, directMillerLine(*x.Mul(&c3, &link.variableAxis), *y.Mul(&c4, &link.variableAxis)))
					} else {
						step.Lines = append(step.Lines, directMillerLine(c3, c4))
					}
				} else if !useFixedPair {
					step.FixedLines = append(step.FixedLines, directfp.FixedMillerLine{R0: fixedFp2(line.R0), R1: fixedFp2(line.R1)})
				}
			}
			if useFixedPair {
				i := pair - fixedStart
				field := fmt.Sprintf("FixedPairs_%d", i)
				ports = append(ports, sharedReleasePort(field+"_Powers", fmt.Sprintf("%s.fixed-scale.%d", kind, i)))
				step.FixedPairs = append(step.FixedPairs, directfp.FixedMillerLinePair{
					Coefficients: fixedMillerPairCoefficients(pairLines[0], pairLines[1]),
					Powers:       normalization.FixedPowers[i],
				})
			}
		}
		factors := millerRoundFactors(tables, scales, round, lineCount, axis)
		accumulator, step.Middle = fusedMillerTransition(accumulator, factors, residueFactor, round >= 0)
		if len(step.Middle) != 0 {
			ports = append(ports, sharedReleasePort("Middle_0", resultWire+".square"))
		}
		step.After = directfp.ValueOfFp12(accumulator)
		if windowAccumulators != nil && round >= last-2 {
			windowAccumulators[1<<(last-round)] = millerWindowAccumulator{accumulator, resultWire}
		}
		cs, err := compileStep(round, &step)
		if err != nil {
			return err
		}
		if link != nil {
			if err := link.addStage(fmt.Sprintf("%s-miller-%d", kind, round), cs, &step, ports...); err != nil {
				return err
			}
		}
		if !publicOnly && (link == nil || round == -1) {
			w, solved, err := solveStep(cs, &step)
			if err != nil {
				return fmt.Errorf("retained Miller accumulator transition %d: %v", round, err)
			}
			if round == -1 {
				if err := checkFinalMillerRows(cs.(*bn254cs.R1CS), w, solved.(*bn254cs.R1CSSolution).W); err != nil {
					return err
				}
				finalStep = step
				finalSource = cs
			}
		}
		beforePort = sharedReleasePort("Before", resultWire)
	}
	var power, shiftedNative bn254.E12
	power.Exp(residue.inverse, &residue.loopExponent)
	shiftedNative.Mul(&native, &power)
	if !publicOnly {
		var factor bn254.E12
		factor.Inverse(&shiftedNative).Mul(&factor, &accumulator)
		if factor.IsZero() || !factor.C1.IsZero() {
			return errors.New("direct trace differs from the native Miller loop and inverse-root power modulo Fp6*")
		}
		if unitResidue {
			if correction := millerResidueCorrection(accumulator, residue.inverse, *fixed); !correction.IsOne() {
				return errors.New("the normalized Miller correction must be one")
			}
		} else {
			residue.correction.Mul(&residue.correction, &factor)
		}
	}
	product := accumulator
	millerWire := kind + ".miller.result"
	var fixedInverse *bn254.E12
	if foldFixed {
		if fixed == nil || fixed.IsZero() {
			return errors.New("the compact Miller proof requires a finite fixed factor")
		}
		fixedInverse = new(bn254.E12).Inverse(fixed)
	} else if fixed != nil {
		product.Mul(&product, fixed)
		combinedWire := kind + ".miller.combined"
		multiply, err := link.compileStage("release-fixed-miller-product", &directTargetMultiplication{})
		if err != nil {
			return err
		}
		if err := link.bindStage(kind+"-fixed-pairing", multiply, &directTargetMultiplication{
			Left: directfp.ValueOfFp12(accumulator), Right: directfp.ValueOfFp12(*fixed), Product: directfp.ValueOfFp12(product),
		}, sharedReleasePort("Left", millerWire), fixedReleasePort("Right"), sharedReleasePort("Product", combinedWire)); err != nil {
			return err
		}
		millerWire = combinedWire
	}
	if unitResidue {
		err = bindMillerUnitResidue(kind, millerWire, product, residue.inverse, *fixedInverse, link)
	} else {
		err = bindMillerResidue(kind, millerWire, product, residue, fixedInverse, link)
	}
	if err != nil {
		return err
	}
	if publicOnly {
		return nil
	}
	var one fp.Element
	one.SetOne()
	accumulator.C1.B2.A1.Add(&accumulator.C1.B2.A1, &one)
	finalStep.After = directfp.ValueOfFp12(accumulator)
	_, _, err = solveStep(finalSource, &finalStep)
	var rejected *bn254cs.UnsatisfiedConstraintError
	if !errors.As(err, &rejected) {
		return fmt.Errorf("final accumulator constraints must refuse the changed value: %v", err)
	}
	return nil
}

func checkFinalMillerRows(cs *bn254cs.R1CS, w witness.Witness, assignment fr.Vector) error {
	public, err := w.Public()
	if err != nil {
		return err
	}
	fixed := append([]fr.Element{fr.One()}, public.Vector().(fr.Vector)...)
	rows, err := bqs.NewRowMeasurement(cs, fixed)
	if err != nil {
		return err
	}
	if err := rows.RequireNoExternalCommitments(); err != nil {
		return err
	}
	packed, err := rows.Pack(assignment)
	if err != nil {
		return err
	}
	return rows.CheckRows(packed)
}
