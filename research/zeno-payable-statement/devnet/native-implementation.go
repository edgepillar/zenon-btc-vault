//go:build devnet

package implementation

import (
	"errors"
	"math/big"

	"github.com/zenon-network/go-zenon/chain/nom"
	"github.com/zenon-network/go-zenon/chain/store"
	"github.com/zenon-network/go-zenon/common/types"
	"github.com/zenon-network/go-zenon/vm/constants"
	"github.com/zenon-network/go-zenon/vm/embedded/definition"
)

// InspectPayableCheckpoint reads the same inputs used by SubmitBatch.
func InspectPayableCheckpoint(snapshot store.Momentum, executor types.Address, commitment []byte) (types.Hash, types.Hash, error) {
	var zero types.Hash
	method := NewPayableSettlementSubmitBatchMethod(definition.SettlementSubmitBatchMethodName)
	data, err := definition.ABISettlement.PackMethod(method.MethodName, commitment)
	if err != nil {
		return zero, zero, err
	}
	proposed, err := method.decode(&nom.AccountBlock{
		ChainIdentifier: validityChainID, BlockType: nom.BlockTypeUserSend,
		Address: executor, ToAddress: types.SettlementContract, Amount: new(big.Int), Data: data,
	})
	if err != nil || len(proposed.proof) != 0 || proposed.entry.BatchId != validityStartBatch {
		return zero, zero, errors.New("expected the first unsigned payable batch commitment")
	}
	storage := snapshot.GetAccountStore(types.SettlementContract).Storage()
	if _, err := definition.GetBatchEntry(storage, proposed.entry.DomainId, proposed.entry.BatchId); err != constants.ErrDataNonExistent {
		return zero, zero, errors.New("expected the payable batch to be absent")
	}
	journal, anchor, err := method.profile.deriveJournal(storage, snapshot, proposed)
	if err != nil {
		return zero, zero, err
	}
	return journal, types.Hash(anchor[16:]), nil
}
