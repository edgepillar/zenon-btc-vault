package directfp

import "github.com/consensys/gnark/frontend"

// G1Point uses canonical affine coordinates and represents infinity as (0,0).
type G1Point struct{ X, Y Limbs }

type g1Projective struct{ x, y, z Limbs }

const G1WindowBits = 4

// AssertG1WindowAdd selects a fixed multiple with little-endian bits and
// adds it to the accumulator. The caller binds the table to the fixed key
// and the digits to the corresponding window of the scalar.
func AssertG1WindowAdd(api frontend.API, before, after G1Point, table [1 << G1WindowBits]G1Point, digits [G1WindowBits]frontend.Variable) error {
	var weights [1 << G1WindowBits]frontend.Variable
	weights[0] = 1
	// Each prefix splits its weight between the two possible next bits.
	// The same one-hot weights select all eight coordinates of one point.
	for i, bit := range digits {
		api.AssertIsBoolean(bit)
		size := 1 << i
		for j := range size {
			weights[j+size] = api.Mul(weights[j], bit)
			weights[j] = api.Sub(weights[j], weights[j+size])
		}
	}
	var selected G1Point
	for i := range limbCount {
		var x, y frontend.Variable = 0, 0
		for j, weight := range weights {
			x = api.Add(x, api.Mul(weight, table[j].X[i]))
			y = api.Add(y, api.Mul(weight, table[j].Y[i]))
		}
		selected.X[i], selected.Y[i] = x, y
	}
	return AssertG1Sum(api, before, selected, after)
}

// AssertG1Sum checks addition of linked G1 points, including infinity.
func AssertG1Sum(api frontend.API, a, b, result G1Point) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api}
	f.assertAffineG1(f.addProjectiveG1(f.projectiveG1(a), f.projectiveG1(b)), result)
	return nil
}

func (f field) projectiveG1(p G1Point) g1Projective {
	assertCanonical(f.api, p.X, p.Y)
	identity := f.api.IsZero(f.api.Add(f.sumLimbs(p.X), f.sumLimbs(p.Y)))
	return g1Projective{
		p.X, f.selectG1Limbs(identity, Limbs{1, 0, 0, 0, 0, 0}, p.Y),
		Limbs{f.api.Sub(1, identity), 0, 0, 0, 0, 0},
	}
}

func (f field) assertAffineG1(p g1Projective, want G1Point) {
	assertCanonical(f.api, want.X, want.Y)
	infinity := f.api.IsZero(f.sumLimbs(p.z))
	f.api.AssertIsEqual(infinity, f.api.IsZero(f.api.Add(f.sumLimbs(want.X), f.sumLimbs(want.Y))))
	// The all-zero projective tuple is invalid, including at infinity.
	f.api.AssertIsEqual(f.api.Mul(infinity, f.api.IsZero(f.sumLimbs(p.y))), 0)
	x, y := f.mul(want.X, p.z), f.mul(want.Y, p.z)
	finite := f.api.Sub(1, infinity)
	for i := range limbCount {
		f.api.AssertIsEqual(x[i], p.x[i])
		f.api.AssertIsEqual(f.api.Mul(finite, f.api.Sub(y[i], p.y[i])), 0)
	}
}

func (f field) sumLimbs(a Limbs) frontend.Variable {
	// The sum of canonical limbs cannot wrap in the scalar field.
	return f.api.Add(a[0], a[1], a[2], a[3])
}

func (f field) selectG1Limbs(bit frontend.Variable, a, b Limbs) (out Limbs) {
	for i := range out {
		out[i] = f.api.Select(bit, a[i], b[i])
	}
	return out
}

// Renes, Costello and Batina's complete homogeneous addition for a=0.
// BN254 uses b=3, so the formula uses 3*b=9.
// https://eprint.iacr.org/2015/1060, Algorithm 7.
func (f field) addProjectiveG1(a, b g1Projective) g1Projective {
	xx, yy, zz := f.mul(a.x, b.x), f.mul(a.y, b.y), f.mul(a.z, b.z)
	xy := f.sub(f.sub(f.mul(f.add(a.x, a.y), f.add(b.x, b.y)), xx), yy)
	yz := f.sub(f.sub(f.mul(f.add(a.y, a.z), f.add(b.y, b.z)), yy), zz)
	xz := f.sub(f.sub(f.mul(f.add(a.x, a.z), f.add(b.x, b.z)), xx), zz)
	nine := Limbs{9, 0, 0, 0, 0, 0}
	zz9 := f.mul(nine, zz)
	plus, minus := f.add(yy, zz9), f.sub(yy, zz9)
	xx3 := f.add(f.add(xx, xx), xx)
	xz9 := f.mul(nine, xz)
	return g1Projective{
		x: f.sub(f.mul(xy, minus), f.mul(yz, xz9)),
		y: f.add(f.mul(plus, minus), f.mul(xx3, xz9)),
		z: f.add(f.mul(yz, plus), f.mul(xx3, xy)),
	}
}
