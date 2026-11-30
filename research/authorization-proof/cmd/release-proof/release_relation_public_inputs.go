package main

import (
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/constraint"
)

func releasePairingPoints(cert *releaseCertificate, scalars [3]fr.Element) (points [4]bn254.G1Affine, twists [4]bn254.G2Affine, err error) {
	proof, vk := &cert.proof, &cert.key
	var linear, alphaNeg bn254.G1Affine
	if _, err := linear.MultiExp(vk.G1.K[1:], scalars[:], ecc.MultiExpConfig{}); err != nil {
		return points, twists, err
	}
	linear.Add(&linear, &vk.G1.K[0]).Add(&linear, &proof.Commitments[0])
	alphaNeg.Neg(&vk.G1.Alpha)
	var deltaNeg, gammaNeg bn254.G2Affine
	deltaNeg.Neg(&vk.G2.Delta)
	gammaNeg.Neg(&vk.G2.Gamma)
	return [4]bn254.G1Affine{proof.Ar, proof.Krs, linear, alphaNeg}, [4]bn254.G2Affine{proof.Bs, deltaNeg, gammaNeg, vk.G2.Beta}, nil
}

func commitmentScalars(cert *releaseCertificate) (scalars [3]fr.Element, err error) {
	derived, err := fr.Hash(cert.proof.Commitments[0].Marshal(), []byte(constraint.CommitmentDst), 1)
	if err != nil {
		return scalars, err
	}
	scalars[0].SetBytes(cert.instance[:16])
	scalars[1].SetBytes(cert.instance[16:])
	scalars[2] = derived[0]
	return scalars, nil
}
