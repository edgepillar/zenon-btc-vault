package directfp

import (
	"errors"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

// Fp2 holds the coefficients of a0 + a1*u, where u^2 = -1.
type Fp2 struct{ A0, A1 Limbs }

func init() { solver.RegisterHint(div2Witness) }

func ValueOfFp2(value bn254.E2) Fp2 {
	real := words(value.A0.BigInt(new(big.Int)))
	imag := words(value.A1.BigInt(new(big.Int)))
	return Fp2{Limbs{real[0], real[1], real[2], real[3]}, Limbs{imag[0], imag[1], imag[2], imag[3]}}
}

func (f field) add2(a, b Fp2) Fp2 {
	return Fp2{f.add(a.A0, b.A0), f.add(a.A1, b.A1)}
}

func (f field) sub2(a, b Fp2) Fp2 {
	return Fp2{f.sub(a.A0, b.A0), f.sub(a.A1, b.A1)}
}

func (f field) mul2(a, b Fp2) Fp2 {
	return Fp2{
		f.productSum([]weightedProduct{{a.A0, b.A0, 1}, {a.A1, b.A1, -1}}),
		f.productSum([]weightedProduct{{a.A0, b.A1, 1}, {a.A1, b.A0, 1}}),
	}
}

func (f field) square2(a Fp2) Fp2 {
	return Fp2{
		f.productSum([]weightedProduct{{a.A0, a.A0, 1}, {a.A1, a.A1, -1}}),
		f.productSum([]weightedProduct{{a.A0, a.A1, 2}}),
	}
}

func (f field) assertEqual2(a, b Fp2) {
	for i := range limbCount {
		f.api.AssertIsEqual(a.A0[i], b.A0[i])
		f.api.AssertIsEqual(a.A1[i], b.A1[i])
	}
}

func (f field) div2(num, den Fp2) Fp2 {
	// The eight canonical limb values sum to less than 2^67. An inverse
	// constraint on the sum excludes a zero denominator.
	f.api.AssertIsDifferent(f.api.Add(den.A0[0], den.A0[1], den.A0[2], den.A0[3],
		den.A1[0], den.A1[1], den.A1[2], den.A1[3]), 0)
	var in [4 * limbCount]frontend.Variable
	for i, limbs := range [4]Limbs{num.A0, num.A1, den.A0, den.A1} {
		copy(in[i*limbCount:], limbs[:])
	}
	w := f.hint(div2Witness, 2*limbCount, in[:]...)
	quotient := Fp2{Limbs(w[:limbCount]), Limbs(w[limbCount:])}
	assertCanonical(f.api, quotient.A0, quotient.A1)
	f.assertEqual2(f.mul2(den, quotient), num)
	return quotient
}

func div2Witness(_ *big.Int, in, out []*big.Int) error {
	if len(in) != 4*limbCount || len(out) != 2*limbCount {
		return errors.New("unexpected quadratic-extension division hint shape")
	}
	var num, den bn254.E2
	num.A0.SetBigInt(fromWords(in[:limbCount]))
	num.A1.SetBigInt(fromWords(in[limbCount : 2*limbCount]))
	den.A0.SetBigInt(fromWords(in[2*limbCount : 3*limbCount]))
	den.A1.SetBigInt(fromWords(in[3*limbCount:]))
	var result bn254.E2
	if !den.IsZero() {
		result.Inverse(&den).Mul(&result, &num)
	}
	for i, limb := range words(result.A0.BigInt(new(big.Int))) {
		out[i].Set(limb)
	}
	for i, limb := range words(result.A1.BigInt(new(big.Int))) {
		out[limbCount+i].Set(limb)
	}
	return nil
}
