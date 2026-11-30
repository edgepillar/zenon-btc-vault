package praxis

import (
	"bytes"
	"errors"

	bw6 "github.com/consensys/gnark-crypto/ecc/bw6-761"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fp"
)

// The BW6-761 seed and G1 endomorphism constant at gnark-crypto 1b28c4e97311.
const bw6Seed uint64 = 0x8508c00000000001

var bw6G1CubeRoot = func() fp.Element {
	var root fp.Element
	if _, err := root.SetString("1968985824090209297278610739700577151397666382303825728450741611566800370218827257750865013421937292370006175842381275743914023380727582819905021229583192207421122272650305267822868639090213645505120388400344940985710520836292650"); err != nil {
		panic(err)
	}
	return root
}()

func decodeCoordinateG1(encoded []byte, point *bw6.G1Affine) error {
	// Decode the representation, then apply the exact G1 membership
	// equation below with its shared scalar multiplication.
	decoder := bw6.NewDecoder(bytes.NewReader(encoded), bw6.NoSubgroupChecks())
	if err := decoder.Decode(point); err != nil {
		return err
	}
	canonical := point.Bytes()
	if !bytes.Equal(canonical[:], encoded) {
		return errors.New("noncanonical Praxis G1 point")
	}
	if !point.IsOnCurve() || !checkCoordinateG1Subgroup(point) {
		return errors.New("Praxis G1 point is outside the required subgroup")
	}
	return nil
}

func multiplyG1BySeed(point *bw6.G1Jac) bw6.G1Jac {
	// Start at the leading one of the 64-bit seed. Plain group
	// arithmetic also works for points whose membership is unknown.
	result := *point
	for bit := 62; bit >= 0; bit-- {
		result.DoubleAssign()
		if bw6Seed&(uint64(1)<<bit) != 0 {
			result.AddAssign(point)
		}
	}
	return result
}

func checkCoordinateG1Subgroup(point *bw6.G1Affine) bool {
	// The pinned test checks phi([x^3-x^2+1]P) == -[x+1]P.
	// Apply the endomorphism after scalar multiplication to reuse [x]P.
	var original bw6.G1Jac
	original.FromAffine(point)
	seedPoint := multiplyG1BySeed(&original)
	image := seedPoint
	image.SubAssign(&original)
	image = multiplyG1BySeed(&image)
	image = multiplyG1BySeed(&image)
	image.AddAssign(&original)
	image.X.Mul(&image.X, &bw6G1CubeRoot)
	seedPoint.AddAssign(&original).Neg(&seedPoint)
	return image.Equal(&seedPoint)
}
