package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
)

func TestPayableRegisteredInstance(t *testing.T) {
	directory := os.Getenv("PAYABLE_REGISTRATION_DIR")
	if directory == "" {
		t.Skip("source-pinned registration archive is unavailable")
	}
	authPath := filepath.Join(directory, "recorded", "payable-authorizations.json")
	regPath := filepath.Join(directory, "recorded", "bitcoin-registration.json")
	auth, err := readInput(authPath, 49_152)
	if err != nil {
		t.Fatal(err)
	}
	const regSHA = "36b6bdb3635b94076404be87d2f322c6b34b4ed66e1398bc96a45140df7ccbad"
	reg, err := readPinned(regPath, regSHA, 8192)
	if err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"select-payable-registration", authPath, shaHex(auth), regPath, regSHA}); err != nil {
		t.Fatal(err)
	}
	registration, err := decodePayableRegistration(auth, reg)
	if err != nil {
		t.Fatal(err)
	}
	roster, err := testAuthorityRoster()
	if err != nil {
		t.Fatal(err)
	}
	instance := payableRegisteredInstance(registration, roster.digest)
	fmt.Printf("PAYABLE_REGISTERED_INSTANCE instance=%x funding=%d refund=%d claims=%d\n",
		instance, registration.fundingHeight, registration.refundHeight, len(registration.claims))

	var authorization payableAuthorizationRecord
	var bitcoin payableBitcoinRecord
	if json.Unmarshal(auth, &authorization) != nil || json.Unmarshal(reg, &bitcoin) != nil {
		t.Fatal("could not decode the pinned records for controls")
	}
	encode := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	t.Run("stable instance across new journal and post-state", func(t *testing.T) {
		changedAuth, changedBitcoin := authorization, bitcoin
		changedAuth.Journal, changedBitcoin.Journal = fmt.Sprintf("%064x", 1), fmt.Sprintf("%064x", 1)
		changedAuth.PostStateRoot, changedBitcoin.PostStateRoot = fmt.Sprintf("%064x", 2), fmt.Sprintf("%064x", 2)
		changed, err := decodePayableRegistration(encode(changedAuth), encode(changedBitcoin))
		if err != nil {
			t.Fatal(err)
		}
		if payableRegisteredInstance(changed, roster.digest) != instance {
			t.Fatal("future batch evidence changed the registered instance")
		}
	})
	t.Run("both signed byte digests affect the instance", func(t *testing.T) {
		changed := registration
		changed.claims[0].parent[0] ^= 1
		if payableRegisteredInstance(changed, roster.digest) == instance {
			t.Fatal("the instance did not bind the original parent")
		}
		changed = registration
		changed.claims[1].child[0] ^= 1
		if payableRegisteredInstance(changed, roster.digest) == instance {
			t.Fatal("the instance did not bind the original child")
		}
	})
	t.Run("funding height and refund window affect the instance", func(t *testing.T) {
		changed := bitcoin
		changed.FundingHeight++
		changed.RefundHeight++
		selected, err := decodePayableRegistration(auth, encode(changed))
		if err != nil {
			t.Fatal(err)
		}
		if payableRegisteredInstance(selected, roster.digest) == instance {
			t.Fatal("the instance did not bind the original funding and refund window")
		}
		changed.RefundHeight++
		if _, err := decodePayableRegistration(auth, encode(changed)); err == nil {
			t.Fatal("accepted an invalid refund window")
		}
	})
	t.Run("swapped Bitcoin packages", func(t *testing.T) {
		changed := bitcoin
		changed.Packages[0], changed.Packages[1] = changed.Packages[1], changed.Packages[0]
		if _, err := decodePayableRegistration(auth, encode(changed)); err == nil {
			t.Fatal("accepted a package for a different payable authorization")
		}
	})
	t.Run("BN254 registration circuit", func(t *testing.T) {
		shape := &payableRegistrationCircuit{RosterDigest: roster.digest}
		cs, err := compilePath(ecc.BN254, "payable-registered-instance", shape)
		if err != nil {
			t.Fatal(err)
		}
		solve := func(t *testing.T, assignment *payableRegistrationCircuit) error {
			t.Helper()
			witness, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
			if err != nil {
				t.Fatal(err)
			}
			return cs.IsSolved(witness)
		}
		if err := solve(t, payableRegistrationAssignment(registration, roster.digest)); err != nil {
			t.Fatal(err)
		}
		for name, change := range map[string]func(*payableRegistrationCircuit){
			"changed funding block": func(c *payableRegistrationCircuit) {
				c.FundingBlock[0] = registration.fundingBlock[0] ^ 1
			},
			"changed child": func(c *payableRegistrationCircuit) {
				c.Claims[1].Child[0] = registration.claims[1].child[0] ^ 1
			},
			"swapped claims": func(c *payableRegistrationCircuit) {
				c.Claims[0], c.Claims[1] = c.Claims[1], c.Claims[0]
			},
		} {
			t.Run(name, func(t *testing.T) {
				assignment := payableRegistrationAssignment(registration, roster.digest)
				change(assignment)
				if err := solve(t, assignment); err == nil {
					t.Fatal("the circuit accepted a changed payable registration")
				}
			})
		}
	})
}
