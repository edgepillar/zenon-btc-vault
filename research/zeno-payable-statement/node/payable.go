package implementation

import (
	"bytes"
	"errors"

	"github.com/zenon-network/go-zenon/chain/nom"
	"github.com/zenon-network/go-zenon/common/db"
	"github.com/zenon-network/go-zenon/common/types"
	"github.com/zenon-network/go-zenon/common/vaultvalidity"
	"github.com/zenon-network/go-zenon/vm/constants"
	"github.com/zenon-network/go-zenon/vm/embedded/definition"
)

type payableCallSource interface {
	GetAccountBlockByHash(types.Hash) (*nom.AccountBlock, error)
	GetBlockConfirmationHeight(types.Hash) (uint64, error)
	GetMomentumByHeight(uint64) (*nom.Momentum, error)
}

// derivePayableJournal reads the native admission records. The caller supplies
// the input-chain anchor for the selected profile.
func derivePayableJournal(storage db.DB, source payableCallSource, chain uint64, start statement.Digest, commitment []byte) (statement.Digest, statement.Digest, error) {
	var zero statement.Digest
	entry, _, submitted, err := decodeBatchCommitment(commitment)
	if err != nil || submitted != 0 || entry.BatchId == 0 {
		return zero, zero, errors.New("invalid payable batch commitment")
	}
	cursor, err := definition.GetInputSequenceCursor(storage, entry.DomainId)
	if err != nil || cursor.NextBatchId != entry.BatchId {
		return zero, zero, errors.New("payable batch does not extend the cursor")
	}
	parent, err := definition.GetBatchEntry(storage, entry.DomainId, entry.BatchId-1)
	if err != nil || parent.PostStateRoot != entry.PreStateRoot {
		return zero, zero, errors.New("payable batch pre-state differs from the accepted parent")
	}
	records, err := collectBatchInputs(storage, entry.DomainId, cursor.ConsumedInputCount, entry.FirstInputSeq, entry.LastInputSeq)
	if err != nil {
		return zero, zero, err
	}
	calls := make([]statement.PayableCall, 0, len(records))
	for i, record := range records {
		ordinal, err := definition.GetDomainInputOrdinal(storage, entry.DomainId, cursor.ConsumedInputCount+uint64(i))
		if err != nil {
			return zero, zero, err
		}
		call, err := readPayableCall(source, chain, ordinal, record)
		if err != nil {
			return zero, zero, err
		}
		calls = append(calls, call)
	}
	return statement.PayableJournal(chain, cursor.ConsumedInputCount, entry.FirstInputSeq, entry.LastInputSeq, start, calls, commitment)
}

func readPayableCall(source payableCallSource, chain uint64, ordinal *definition.DomainInputOrdinal, record *definition.AssignedIndexRecord) (statement.PayableCall, error) {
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
