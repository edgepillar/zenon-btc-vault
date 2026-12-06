package statement

import (
	"crypto/sha256"
	"errors"
	"math"
)

const MaxPayableCalls = 64

// PayableCall includes the optional value admitted with a CallL2 input.
// The amount is a 32-byte unsigned big-endian quantity.
type PayableCall struct {
	Call
	DepositAsset  Digest
	DepositAmount Digest
}

// PayableJournal binds the full ordered range of admitted calls to the
// canonical batch commitment. The caller authenticates the range against
// Settlement or re-executes it in the guest.
func PayableJournal(chain, ordinal, first, last uint64, start Digest, calls []PayableCall, commitment []byte) (Digest, Digest, error) {
	var zero Digest
	count := len(calls)
	if count == 0 || count > MaxPayableCalls || ordinal > math.MaxUint64-uint64(count) ||
		start == zero || len(commitment) == 0 || calls[0].Index != first || calls[count-1].Index != last {
		return zero, zero, errors.New("invalid payable batch range")
	}
	end := start
	for i, call := range calls {
		if (i > 0 && calls[i-1].Index >= call.Index) || call.SourceHash == zero ||
			call.MomentumHeight == 0 || call.MomentumTime == 0 || call.MomentumHash == zero ||
			call.Contract == zero || (call.DepositAmount == zero) != (call.DepositAsset == zero) {
			return zero, zero, errors.New("invalid payable input")
		}
		// Reuse the historical serialization of the call and its context.
		common := Link(end, ordinal+uint64(i), call.Call)
		data := append([]byte("zeno-devnet-validity-payable-call-v2\x00"), common[:]...)
		data = append(data, call.DepositAsset[:]...)
		data = append(data, call.DepositAmount[:]...)
		end = sha256.Sum256(data)
	}
	base := Journal(chain, ordinal, uint32(count), start, end, commitment)
	return sha256.Sum256(append([]byte("zeno-devnet-validity-payable-proposal-v2\x00"), base[:]...)), end, nil
}
