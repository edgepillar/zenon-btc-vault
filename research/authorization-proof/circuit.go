package main

import (
	"bytes"
	"crypto/sha3"
	"encoding/hex"

	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/math/uints"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bitsha3"
)

const (
	authorizationTag = "zenon-btc-vault/contract-authorization\x00\x01"
	statementTag     = "zenon-btc-vault/groth16-authorization\x00\x01"
	bitcoinTargetLen = 100
	maxBitcoinSats   = 21_000_000 * 100_000_000
)

var (
	contractID = fixtureHex("4dbe92ecf9f3a3a71d87f561a9f11cfe6b6ba0467d8103d004af0d258150a0e4")
	custodian  = fixtureHex("0073959db8921fbd1b5b8ad158f9d3c555deaa79")
	regtest    = fixtureHex("0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206")
	source     = fixtureHex("000000000000004500000001") // chain 69, domain 1
	quotaAfter = fixtureHex("00000000000000600000000000000060")
	callHeader = append(append(fixtureHex("0000000000989680"), make([]byte, 64)...), fixtureHex("00000024c3ab03af")...)
	slotPath   = sha3.Sum256(bytes.Join([][]byte{contractID, {0x01}}, nil))
	quotaPath  = sha3.Sum256(bytes.Join([][]byte{contractID, {0x00, 0x05}}, nil))
)

func fixtureHex(s string) []byte {
	raw, err := hex.DecodeString(s)
	if err != nil {
		panic("invalid fixed fixture constant")
	}
	return raw
}

type authorizationCircuit struct {
	Statement [32]frontend.Variable `gnark:",public"`
	Context   [32]frontend.Variable
	Caller    [20]frontend.Variable
	SendHash  [32]frontend.Variable
	Target    [bitcoinTargetLen]frontend.Variable
}

func (c *authorizationCircuit) Define(api frontend.API) error {
	b, err := uints.NewBytes(api)
	if err != nil {
		return err
	}
	u, err := uints.New[uints.U64](api)
	if err != nil {
		return err
	}
	pub := bitsha3.Bytes(api, b, c.Statement[:])
	context := bitsha3.Bytes(api, b, c.Context[:])
	caller := bitsha3.Bytes(api, b, c.Caller[:])
	send := bitsha3.Bytes(api, b, c.SendHash[:])
	target := bitsha3.Bytes(api, b, c.Target[:])
	constant := uints.NewU8Array
	hash := func(parts ...[]uints.U8) []uints.U8 { return bitsha3.Sum256(api, b, u, parts...) }

	for i, x := range custodian {
		b.AssertIsEqual(caller[i], uints.NewU8(x))
	}
	for i, x := range regtest {
		b.AssertIsEqual(target[i], uints.NewU8(x))
	}
	for i, x := range []byte{0x00, 0x16, 0x00, 0x14} {
		b.AssertIsEqual(target[76+i], uints.NewU8(x))
	}
	var amount frontend.Variable = 0
	for _, satByte := range target[68:76] {
		amount = api.Add(api.Mul(amount, 256), b.Value(satByte))
	}
	api.AssertIsDifferent(amount, 0)
	api.AssertIsLessOrEqual(amount, maxBitcoinSats)

	moduleContract := constant(contractID)
	commitment := hash(constant([]byte(authorizationTag)), constant(source), moduleContract, target)
	inputHash := hash(constant([]byte{0}), send, moduleContract, constant(callHeader), commitment)
	slotWrite := append(constant(slotPath[:]), constant([]byte{0, 0, 0, 32})...)
	slotWrite = append(slotWrite, commitment...)
	quotaWrite := constant(bytes.Join([][]byte{quotaPath[:], {0, 0, 0, 16}, quotaAfter}, nil))
	first, second := slotWrite, quotaWrite
	if bytes.Compare(slotPath[:], quotaPath[:]) > 0 {
		first, second = second, first
	}
	diffHash := hash(constant([]byte{0, 0, 0, 2}), first, second)
	out := hash(constant([]byte(statementTag)), context, moduleContract, caller, send, commitment, inputHash, diffHash)
	for i := range out {
		b.AssertIsEqual(pub[i], out[i])
	}
	return nil
}
