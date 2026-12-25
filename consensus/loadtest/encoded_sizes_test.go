// Writes the real encoded sizes of consensus messages, and the time to verify a
// commit, for a range of validator counts, one JSON object per line.
//
// This file is not part of the patch set. check-sizes.sh compiles it into the
// `types` package of a patched CometBFT tree with `go test -overlay`, so the
// tree itself is not changed.
package types

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cometbft/cometbft/crypto/mldsa65"
	cmtcons "github.com/cometbft/cometbft/proto/tendermint/consensus"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	cmtversion "github.com/cometbft/cometbft/proto/tendermint/version"
	"github.com/cometbft/cometbft/version"
)

type sizeRow struct {
	Validators int    `json:"validators"`
	ChainID    string `json:"chain_id"`
	Height     int64  `json:"height"`
	Seconds    int64  `json:"seconds"`
	Nanos      int64  `json:"nanos"`
	Power      int64  `json:"power"`
	TxBytes    []int  `json:"tx_bytes"`

	Header             int   `json:"header"`
	Commit             int   `json:"commit"`
	MaxCommit          int64 `json:"max_commit"`
	Block              int   `json:"block"`
	BlockWithTxs       int   `json:"block_with_txs"`
	BlockParts         int   `json:"block_parts"`
	Vote               int   `json:"vote"`
	VoteMessage        int   `json:"vote_message"`
	ValidatorSet       int   `json:"validator_set"`
	DuplicateVote      int   `json:"duplicate_vote_evidence"`
	LightAttackThird   int   `json:"light_attack_third"`
	LightAttackAll     int   `json:"light_attack_all"`
	VerifyCommitMicros int64 `json:"verify_commit_micros"`
}

func TestQuartzEncodedSizes(t *testing.T) {
	path := os.Getenv("QUARTZ_SIZES_OUT")
	if path == "" {
		t.Skip("QUARTZ_SIZES_OUT is not set")
	}
	out, err := os.Create(path)
	require.NoError(t, err)
	defer out.Close()

	var counts []int
	for _, s := range strings.Split(os.Getenv("QUARTZ_SIZES_VALIDATORS"), ",") {
		n, err := strconv.Atoi(s)
		require.NoError(t, err)
		counts = append(counts, n)
	}

	for _, n := range counts {
		// Timestamps and heights are variable-length integers: use one case with
		// the longest nanoseconds and one with short fields.
		for _, c := range []struct {
			height, nanos int64
		}{{10_000_000, 999_999_999}, {100, 200_000_000}} {
			row := measure(t, n, c.height, time.Unix(1_800_000_000, c.nanos).UTC())
			line, err := json.Marshal(row)
			require.NoError(t, err)
			fmt.Fprintln(out, string(line))
		}
	}
}

func measure(t *testing.T, n int, height int64, now time.Time) sizeRow {
	const chainID = "quartz-1"
	// The largest supply a genesis may have, shared equally.
	power := int64(1<<59) / int64(n)

	keys := make(map[string]mldsa65.PrivKey, n)
	validators := make([]*Validator, n)
	for i := range validators {
		key := mldsa65.GenPrivKey()
		validators[i] = NewValidator(key.PubKey(), power)
		keys[string(validators[i].Address)] = key
	}
	valSet := NewValidatorSet(validators)
	// A negative priority has the longest encoding (10 bytes). About half the
	// validators of a running chain have one; here all do.
	for _, v := range valSet.Validators {
		v.ProposerPriority = -1
	}
	valSet.Proposer = valSet.Validators[0]

	hash := make([]byte, 32)
	for i := range hash {
		hash[i] = byte(i + 1)
	}
	blockID := BlockID{Hash: hash, PartSetHeader: PartSetHeader{Total: 100, Hash: hash}}

	sign := func(typ cmtproto.SignedMsgType, id BlockID, h int64, i int) *Vote {
		val := valSet.Validators[i]
		v := &Vote{
			Type: typ, Height: h, BlockID: id, Timestamp: now,
			ValidatorAddress: val.Address, ValidatorIndex: int32(i),
		}
		sig, err := keys[string(val.Address)].Sign(VoteSignBytes(chainID, v.ToProto()))
		require.NoError(t, err)
		v.Signature = sig
		return v
	}

	sigs := make([]CommitSig, n)
	for i := range sigs {
		sigs[i] = sign(cmtproto.PrecommitType, blockID, height-1, i).CommitSig()
	}
	commit := NewCommit(height-1, 0, blockID, sigs)

	// The fastest of a few runs, which other work on the machine disturbs least.
	verify := time.Hour
	for i := 0; i < 7; i++ {
		start := time.Now()
		require.NoError(t, valSet.VerifyCommit(chainID, blockID, height-1, commit))
		if d := time.Since(start); d < verify {
			verify = d
		}
	}

	txBytes := []int{180_000, 180_001, 100}
	txs := make([]Tx, len(txBytes))
	for i, l := range txBytes {
		txs[i] = make([]byte, l)
	}
	block := func(txs []Tx) *Block {
		b := MakeBlock(height, txs, commit, nil)
		b.Header.Populate(cmtversion.Consensus{Block: version.BlockProtocol}, chainID, now, blockID,
			valSet.Hash(), valSet.Hash(), hash, hash, hash, valSet.Validators[0].Address)
		require.NoError(t, b.ValidateBasic())
		return b
	}
	empty, full := block(nil), block(txs)
	parts, err := full.MakePartSet(BlockPartSizeBytes)
	require.NoError(t, err)

	vote := sign(cmtproto.PrevoteType, blockID, height, n-1)
	message := cmtcons.Message{Sum: &cmtcons.Message_Vote{Vote: &cmtcons.Vote{Vote: vote.ToProto()}}}

	valSetProto, err := valSet.ToProto()
	require.NoError(t, err)

	otherID := blockID
	otherID.Hash = append([]byte{0xff}, hash[1:]...)
	duplicate, err := NewDuplicateVoteEvidence(vote, sign(cmtproto.PrevoteType, otherID, height, n-1), now, valSet)
	require.NoError(t, err)

	// The size of an evidence list holding one light client attack, which is
	// what the evidence limits are compared with. The attack names every
	// validator that signed the false block, at least a third of the set.
	attack := func(guilty int) int {
		ev := &LightClientAttackEvidence{
			ConflictingBlock: &LightBlock{
				SignedHeader: &SignedHeader{Header: &empty.Header, Commit: commit},
				ValidatorSet: valSet,
			},
			CommonHeight:        height - 1,
			ByzantineValidators: valSet.Validators[:guilty],
			TotalVotingPower:    valSet.TotalVotingPower(),
			Timestamp:           now,
		}
		data := EvidenceData{Evidence: EvidenceList{ev}}
		return int(data.ByteSize())
	}

	return sizeRow{
		Validators: n, ChainID: chainID, Height: height,
		Seconds: now.Unix(), Nanos: int64(now.Nanosecond()), Power: power, TxBytes: txBytes,
		Header:             empty.Header.ToProto().Size(),
		Commit:             commit.ToProto().Size(),
		MaxCommit:          MaxCommitBytes(n),
		Block:              empty.Size(),
		BlockWithTxs:       full.Size(),
		BlockParts:         int(parts.Total()),
		Vote:               vote.ToProto().Size(),
		VoteMessage:        message.Size(),
		ValidatorSet:       valSetProto.Size(),
		DuplicateVote:      len(duplicate.Bytes()),
		LightAttackThird:   attack(n/3 + 1),
		LightAttackAll:     attack(n),
		VerifyCommitMicros: verify.Microseconds(),
	}
}
