//go:build devnet

package api

import (
	"errors"

	"github.com/zenon-network/go-zenon/chain/nom"
	"github.com/zenon-network/go-zenon/common/types"
	"github.com/zenon-network/go-zenon/vm/constants"
	"github.com/zenon-network/go-zenon/vm/embedded/implementation"
)

type vaultPayableView struct {
	Height   uint64     `json:"height"`
	Hash     types.Hash `json:"hash"`
	Root     types.Hash `json:"root"`
	Journal  types.Hash `json:"journal"`
	ChainEnd types.Hash `json:"chainEnd"`
}

// GetVaultPayableJournal reads an exact snapshot in the disposable devnet.
func (l *LedgerApi) GetVaultPayableJournal(height uint64, hash types.Hash, executor types.Address, commitment []byte) (*vaultPayableView, error) {
	const chainID = 69
	const genesis = "fab7609bae7fd78eb7d2b0d4a5023832f1a6730921b862f2415da25524698dc9"
	if l.chain.ChainIdentifier() != chainID || l.chain.GetGenesisMomentum().Hash.String() != genesis ||
		height < 2 || len(commitment) > constants.MaxOnChainCommitmentSize {
		return nil, errors.New("expected the selected devnet profile and a bounded proposal")
	}
	insert := l.chain.AcquireInsert("inspect payable vault journal")
	defer insert.Unlock()
	frontier := l.chain.GetFrontierMomentumStore()
	if frontier == nil {
		return nil, errors.New("devnet frontier is unavailable")
	}
	header, err := frontier.GetMomentumByHeight(height)
	if err != nil || header == nil || header.ChainIdentifier != chainID || header.Version != nom.StateRootMomentumVersion ||
		header.Height != height || header.Hash != hash || header.ComputeHash() != hash {
		return nil, errors.New("expected the selected canonical devnet header")
	}
	id := header.Identifier()
	root, err := l.chain.StateRoot(id)
	if err != nil || root.IsZero() || root != header.StateRoot {
		return nil, errors.New("devnet state root differs from the selected header")
	}
	snapshot := l.chain.GetMomentumStore(id)
	if snapshot == nil || snapshot.Identifier() != id {
		return nil, errors.New("selected devnet snapshot is unavailable")
	}
	journal, end, err := implementation.InspectPayableCheckpoint(snapshot, executor, commitment)
	if err != nil {
		return nil, err
	}
	return &vaultPayableView{Height: height, Hash: hash, Root: root, Journal: journal, ChainEnd: end}, nil
}
