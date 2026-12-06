//go:build devnet

package implementation

import (
	"bytes"
	"errors"
	"math"
	"math/big"

	"github.com/zenon-network/go-zenon/chain/nom"
	"github.com/zenon-network/go-zenon/chain/store"
	"github.com/zenon-network/go-zenon/common/db"
	"github.com/zenon-network/go-zenon/common/types"
	"github.com/zenon-network/go-zenon/common/vaultvalidity"
	"github.com/zenon-network/go-zenon/vm/constants"
	"github.com/zenon-network/go-zenon/vm/embedded/definition"
)

// The captured checkpoint already contains five Phase 1 setup batches.
const payableStartBatch = 5

func NewPayableSettlementSubmitBatchMethod(name string) *SettlementValiditySubmitBatchMethod {
	return &SettlementValiditySubmitBatchMethod{
		MethodName: name,
		profile: &validityProfile{
			startBatch: payableStartBatch,
			anchorKey:  payableAnchorKey,
			derive:     derivePayableJournal,
		},
	}
}

func payableAnchorKey(domain uint32) []byte {
	// Give the payable statement its own input-chain anchor.
	return append(validityAnchorKey(domain), 2)
}

func derivePayableJournal(storage db.DB, source admittedCallSource, proposed validityBatch) (types.Hash, []byte, error) {
	var zero types.Hash
	entry := proposed.entry
	if entry.DomainId != validityDomainID || entry.BatchId < payableStartBatch || entry.BatchId == math.MaxUint64 {
		return zero, nil, errors.New("invalid payable batch commitment")
	}
	cursor, err := definition.GetInputSequenceCursor(storage, entry.DomainId)
	if err != nil || cursor.NextBatchId != entry.BatchId {
		return zero, nil, errors.New("payable batch does not extend the cursor")
	}
	parent, err := definition.GetBatchEntry(storage, entry.DomainId, entry.BatchId-1)
	if err != nil || parent.PostStateRoot != entry.PreStateRoot {
		return zero, nil, errors.New("payable batch pre-state differs from the accepted parent")
	}
	start, err := readValidityStart(storage, cursor, parent.PostStateRoot, payableAnchorKey(entry.DomainId), payableStartBatch)
	if err != nil {
		return zero, nil, err
	}
	records, err := collectBatchInputs(storage, entry.DomainId, cursor.ConsumedInputCount, entry.FirstInputSeq, entry.LastInputSeq)
	if err != nil {
		return zero, nil, err
	}
	calls := make([]statement.PayableCall, 0, len(records))
	for i, record := range records {
		ordinal, err := definition.GetDomainInputOrdinal(storage, entry.DomainId, cursor.ConsumedInputCount+uint64(i))
		if err != nil {
			return zero, nil, err
		}
		call, err := readPayableCall(source, validityChainID, ordinal, record)
		if err != nil {
			return zero, nil, err
		}
		calls = append(calls, call)
	}
	journal, end, err := statement.PayableJournal(validityChainID, cursor.ConsumedInputCount, entry.FirstInputSeq, entry.LastInputSeq, start, calls, proposed.commitment)
	if err != nil {
		return zero, nil, err
	}
	return journal, encodeValidityAnchor(entry.BatchId+1, cursor.ConsumedInputCount+uint64(len(calls)), end), nil
}

func readPayableCall(source admittedCallSource, chain uint64, ordinal *definition.DomainInputOrdinal, record *definition.AssignedIndexRecord) (statement.PayableCall, error) {
	var call statement.PayableCall
	send, err := source.GetAccountBlockByHash(ordinal.SourceAccountBlockHash)
	if err != nil {
		return call, err
	}
	if send == nil || send.Hash != ordinal.SourceAccountBlockHash || send.ChainIdentifier != chain ||
		!send.IsSendBlock() || send.ToAddress != types.SettlementContract || send.Amount == nil ||
		send.Amount.Sign() < 0 || send.Amount.BitLen() > 256 || record.Amount == nil ||
		record.Amount.Cmp(send.Amount) != 0 || record.Fee == nil || record.Fee.Sign() != 0 {
		return call, errors.New("payable source differs from the admitted value")
	}
	var asset types.Hash
	if send.Amount.Sign() != 0 {
		asset = definition.AssetIdFromZTS(send.TokenStandard)
	}
	if asset != record.AssetId || record.GlobalInputIndex != ordinal.GlobalInputIndex || record.DomainId != ordinal.DomainId {
		return call, errors.New("payable source differs from the assigned asset or index")
	}
	var param SettlementCallL2Param
	method := definition.SettlementCallL2MethodName
	if err := definition.ABISettlement.UnpackMethod(&param, method, send.Data); err != nil ||
		param.DomainId != ordinal.DomainId || len(param.Payload) > constants.MaxCallPayload ||
		!constants.IsInputGasInBounds(param.PlasmaLimit) {
		return call, errors.New("admitted input is outside the payable CallL2 profile")
	}
	canonical, err := definition.ABISettlement.PackMethod(method, param.DomainId, param.TargetContract, param.PlasmaLimit, param.Payload)
	if err != nil || !bytes.Equal(send.Data, canonical) {
		return call, errors.New("admitted CallL2 ABI bytes are noncanonical")
	}
	height, err := source.GetBlockConfirmationHeight(send.Hash)
	if err != nil || height == 0 {
		return call, errors.New("admitted send has no confirming Momentum")
	}
	header, err := source.GetMomentumByHeight(height)
	if err != nil || header == nil || header.Height != height || header.ChainIdentifier != chain {
		return call, errors.New("admitted send confirmation context differs")
	}
	for _, entry := range header.Content {
		if entry != nil && *entry == send.Header() {
			call.Call = statement.Call{
				Index: ordinal.GlobalInputIndex, SourceHash: send.Hash, Sender: send.Address,
				MomentumHeight: height, MomentumTime: header.TimestampUnix, MomentumHash: header.Hash,
				Contract: param.TargetContract, PlasmaLimit: param.PlasmaLimit, Payload: param.Payload,
			}
			call.DepositAsset = asset
			send.Amount.FillBytes(call.DepositAmount[:])
			return call, nil
		}
	}
	return call, errors.New("admitted send is absent from its confirming Momentum")
}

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
	if err != nil || len(proposed.proof) != 0 || proposed.entry.BatchId != payableStartBatch {
		return zero, zero, errors.New("expected the first unsigned payable batch commitment")
	}
	storage := snapshot.GetAccountStore(types.SettlementContract).Storage()
	if _, err := definition.GetBatchEntry(storage, proposed.entry.DomainId, proposed.entry.BatchId); err != constants.ErrDataNonExistent {
		return zero, zero, errors.New("expected the payable batch to be absent")
	}
	journal, anchor, err := method.profile.derive(storage, snapshot, proposed)
	if err != nil {
		return zero, zero, err
	}
	return journal, types.Hash(anchor[16:]), nil
}
