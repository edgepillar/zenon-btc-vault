package main

import "testing"

func TestRetainedReleaseProofDirectMiller(t *testing.T) {
	cert := retainedReleaseCertificate(t)
	if err := bindDirectPedersen(&cert, nil); err != nil {
		t.Fatal(err)
	}
}

func TestRetainedReleaseProofDirectGroth16(t *testing.T) {
	cert := retainedReleaseCertificate(t)
	scalars := releasePairingScalars(t, &cert)
	if err := bindDirectGroth16(&cert, scalars, nil); err != nil {
		t.Fatal(err)
	}
}
