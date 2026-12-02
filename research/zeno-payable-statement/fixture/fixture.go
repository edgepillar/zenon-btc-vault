// Package fixture provides synthetic account blocks shared by the two
// hosted conformance tests.
package fixture

import (
	"math/big"
	"testing"

	"github.com/zenon-network/go-zenon/chain/nom"
	"github.com/zenon-network/go-zenon/common/types"
	"github.com/zenon-network/go-zenon/common/vaultvalidity"
	"github.com/zenon-network/go-zenon/vm/embedded/definition"
)

const (
	Chain   = 69
	Domain  = 1
	Batch   = 4
	Ordinal = 12
)

var Parent = types.NewHash([]byte("synthetic vault pre-state"))

func Anchor() statement.Digest {
	return statement.Seed(Chain, Domain, Batch, Ordinal, Parent)
}

func Index(i int) uint64 {
	return 17 + 3*uint64(i)
}

type Vector struct {
	Count      int
	Commitment []byte
	Journal    statement.Digest
	End        statement.Digest
}

func Calls(t *testing.T, count int) []*nom.DetailedMomentum {
	t.Helper()
	target := types.NewHash([]byte("synthetic vault contract"))
	calls := make([]*nom.DetailedMomentum, 0, count)
	for i := 0; i < count; i++ {
		data, err := definition.ABISettlement.PackMethod(definition.SettlementCallL2MethodName, uint32(Domain), target, uint64(1_000_000), []byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
		sender := types.PubKeyToAddress([]byte{byte(i % 2)})
		send := &nom.AccountBlock{
			Version: 1, ChainIdentifier: Chain, Height: 1, BlockType: nom.BlockTypeUserSend,
			Address: sender, ToAddress: types.SettlementContract, Data: data,
			Amount: new(big.Int), TokenStandard: types.ZnnTokenStandard,
		}
		switch i {
		case 0:
			send.Amount.SetUint64(1_000_000)
		case 1:
			send.Amount.SetUint64(1_250_000)
			send.TokenStandard = types.QsrTokenStandard
		}
		send.Hash = send.ComputeHash()
		account := send.Header()
		header := &nom.Momentum{
			Version: 3, ChainIdentifier: Chain, Height: 93 + uint64(i),
			TimestampUnix: 1_790_000_000 + 10*uint64(i), Content: nom.MomentumContent{&account},
		}
		header.Hash = header.ComputeHash()
		calls = append(calls, &nom.DetailedMomentum{Momentum: header, AccountBlocks: []*nom.AccountBlock{send}})
	}
	return calls
}
