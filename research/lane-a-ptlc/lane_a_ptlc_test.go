// Lane A exercises the fixed-recipient BIP-340 contract profile in the upstream VM fixture.
package ptlc_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/zenon-network/go-zenon-v1/internal/common"
	"github.com/zenon-network/go-zenon-v1/internal/crypto"
	"github.com/zenon-network/go-zenon-v1/internal/nom"
	"github.com/zenon-network/go-zenon-v1/internal/types"
	"github.com/zenon-network/go-zenon-v1/internal/vm/abi_common"
	"github.com/zenon-network/go-zenon-v1/internal/vm/contracts/ptlc"
	"github.com/zenon-network/go-zenon-v1/internal/vm/vmerr"
)

func TestVaultLaneABIP340(t *testing.T) {
	const chainID uint64 = 1
	const expiration = 2_000
	params := common.AlphanetParams()
	contract := ptlc.NewContract(params)
	method := func(selector [4]byte) abi_common.EmbeddedMethod {
		t.Helper()
		method, ok := contract.GetMethod(selector)
		if !ok {
			t.Fatalf("missing PTLC selector %x", selector)
		}
		return method
	}
	create := method(ptlc.SelectorCreate)
	unlock := method(ptlc.SelectorUnlock)
	reclaim := method(ptlc.SelectorReclaim)

	locker, recipient := testAddr(0x83), testAddr(0x84)
	id := types.Hash{0x85}
	amount := common.FromUint64(1_000)
	// A deterministic fixture key is used only in the in-memory contract tests.
	var key, aux [32]byte
	key[31], aux[0] = 0x49, 0x70
	point, err := crypto.BIP340Pubkey(key[:])
	if err != nil {
		t.Fatal(err)
	}

	pack := func(t *testing.T, name string, arguments ...any) []byte {
		t.Helper()
		data, err := ptlc.ABI().PackMethod(name, arguments...)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	newLock := func(t *testing.T) *ptlcTestCtx {
		t.Helper()
		ctx := newPtlcTestCtx(10, 1_000, params)
		block := &nom.AccountBlock{
			Hash: id, ChainIdentifier: chainID, Address: locker, ToAddress: types.PtlcContract,
			TokenStandard: types.ZnnTokenStandard, Amount: amount,
			Data: pack(t, "Create", int64(expiration), ptlc.PointTypeBIP340, point[:], recipient),
		}
		if err := create.ValidateSendBlock(block); err != nil {
			t.Fatalf("validate Create: %v", err)
		}
		if emitted, err := create.ReceiveBlock(ctx, block); err != nil || len(emitted) != 0 {
			t.Fatalf("Create: emitted %d sends, error %v", len(emitted), err)
		}
		entry, err := ptlc.GetPtlcInfo(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if entry.Id != id || entry.TimeLocked != locker || entry.Destination != recipient ||
			entry.Amount != amount || entry.TokenStandard != types.ZnnTokenStandard ||
			entry.ExpirationTime != expiration || entry.PointType != ptlc.PointTypeBIP340 ||
			!bytes.Equal(entry.PointLock, point[:]) {
			t.Fatal("stored PTLC differs from the registered ZNN terms")
		}
		if _, held, err := ptlc.GetPtlcReclaimLock(ctx, id); err != nil || held {
			t.Fatalf("plain Create must leave no reclaim lock: %v", err)
		}
		return ctx
	}
	unlockData := func(t *testing.T, signingChain uint64) []byte {
		t.Helper()
		message := ptlc.UnlockMessageHash(signingChain, ptlc.PointTypeBIP340, id, recipient)
		witness, err := crypto.SignBIP340(key[:], message[:], aux[:])
		if err != nil {
			t.Fatal(err)
		}
		return pack(t, "Unlock", id, witness[:])
	}
	blockFor := func(sender types.Address, data []byte) *nom.AccountBlock {
		return &nom.AccountBlock{ChainIdentifier: chainID, Address: sender, ToAddress: types.PtlcContract, Data: data}
	}
	requireRefusal := func(t *testing.T, method abi_common.EmbeddedMethod, ctx *ptlcTestCtx, block *nom.AccountBlock, want error) {
		t.Helper()
		emitted, err := method.ReceiveBlock(ctx, block)
		if !errors.Is(err, want) || len(emitted) != 0 {
			t.Fatalf("%s: emitted %d sends, error %v, want %v", method.Name(), len(emitted), err, want)
		}
	}
	requirePayout := func(t *testing.T, method abi_common.EmbeddedMethod, ctx *ptlcTestCtx, block *nom.AccountBlock, to types.Address) {
		t.Helper()
		if err := method.ValidateSendBlock(block); err != nil {
			t.Fatalf("validate %s: %v", method.Name(), err)
		}
		emitted, err := method.ReceiveBlock(ctx, block)
		if err != nil || len(emitted) != 1 {
			t.Fatalf("%s: emitted %d sends, error %v", method.Name(), len(emitted), err)
		}
		payout := emitted[0]
		if payout.Address != types.PtlcContract || payout.ToAddress != to ||
			payout.TokenStandard != types.ZnnTokenStandard || payout.Amount != amount {
			t.Fatalf("%s: contract send differs from the exact ZNN recipient and amount", method.Name())
		}
		if _, err := ptlc.GetPtlcInfo(ctx, id); !errors.Is(err, vmerr.ErrDataNonExistent) {
			t.Fatalf("%s: expected the spend to consume the original PTLC, got %v", method.Name(), err)
		}
	}

	t.Run("fixed_recipient_unlock", func(t *testing.T) {
		ctx := newLock(t)
		ctx.frontier.TimestampUnix = expiration - 1
		valid := unlockData(t, chainID)
		requireRefusal(t, unlock, ctx, blockFor(locker, valid), vmerr.ErrPermissionDenied)
		requireRefusal(t, unlock, ctx, blockFor(recipient, unlockData(t, chainID+1)), vmerr.ErrInvalidPointSignature)
		requirePayout(t, unlock, ctx, blockFor(recipient, valid), recipient)
		requireRefusal(t, unlock, ctx, blockFor(recipient, valid), vmerr.ErrDataNonExistent)
	})
	t.Run("locker_reclaims_at_exact_expiry", func(t *testing.T) {
		ctx := newLock(t)
		data := pack(t, "Reclaim", id)
		ctx.frontier.TimestampUnix = expiration - 1
		requireRefusal(t, reclaim, ctx, blockFor(locker, data), vmerr.ErrReclaimNotDue)

		ctx.frontier.TimestampUnix = expiration
		requireRefusal(t, unlock, ctx, blockFor(recipient, unlockData(t, chainID)), vmerr.ErrExpired)
		requireRefusal(t, reclaim, ctx, blockFor(recipient, data), vmerr.ErrPermissionDenied)
		requirePayout(t, reclaim, ctx, blockFor(locker, data), locker)
		requireRefusal(t, reclaim, ctx, blockFor(locker, data), vmerr.ErrDataNonExistent)
	})
}
