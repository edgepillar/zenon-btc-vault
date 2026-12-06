package main

import (
	"bytes"
	"errors"

	"github.com/Zeno-L2/zeno-executor/internal/codec"
	"github.com/Zeno-L2/zeno-executor/internal/ledger"
	"github.com/zenon-network/go-zenon/common/vaultvalidity"
	"github.com/zenon-network/go-zenon/vm/constants"
)

func payableExecutorJournal(chain, ordinal uint64, start statement.Digest, inputs []ledger.Input, commitment []byte) (statement.Digest, statement.Digest, error) {
	var zero statement.Digest
	proposed, err := codec.DecodeBatchCommitment(commitment)
	if err != nil || proposed.SubmittedAtHeight != 0 || proposed.BatchID == 0 ||
		len(inputs) == 0 || len(inputs) > statement.MaxPayableCalls {
		return zero, zero, errors.New("invalid payable proposal or input count")
	}
	calls := make([]statement.PayableCall, 0, len(inputs))
	for _, input := range inputs {
		decoded, err := codec.DecodeInput(input.Payload)
		if err != nil {
			return zero, zero, err
		}
		call, ok := decoded.Args.(codec.CallL2Args)
		ctx := input.Ctx
		if !ok || len(ctx.SourceData) != 0 || ctx.Caps != nil ||
			len(call.Payload) > constants.MaxCallPayload || !constants.IsInputGasInBounds(call.PlasmaLimit) {
			return zero, zero, errors.New("unexpected payable proposal input")
		}
		canonical, err := decoded.Encode()
		if err != nil || !bytes.Equal(input.Payload, canonical) {
			return zero, zero, errors.New("noncanonical payable proposal input")
		}
		calls = append(calls, statement.PayableCall{
			Call: statement.Call{
				Index: ctx.GlobalInputIndex, SourceHash: decoded.SourceAccountBlockHash, Sender: ctx.L1Sender,
				MomentumHeight: ctx.MomentumHeight, MomentumTime: ctx.MomentumTime, MomentumHash: ctx.MomentumHash,
				Contract: call.TargetContract, PlasmaLimit: call.PlasmaLimit, Payload: call.Payload,
			},
			DepositAsset: call.DepositAsset, DepositAmount: call.DepositAmount,
		})
	}
	return statement.PayableJournal(chain, ordinal, proposed.FirstInputSeq, proposed.LastInputSeq, start, calls, commitment)
}
