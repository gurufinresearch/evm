package types

import (
	"fmt"
	"time"
)

// ── NonceRecord.String() — required by goproto_stringer = false ──────────────

// String satisfies the proto.Message interface for NonceRecord.
// goproto_stringer = false in the proto file suppresses the generated version.
func (r NonceRecord) String() string {
	return fmt.Sprintf(
		"NonceRecord{From:%s Nonce:%x ConsumedAt:%s PruneAfter:%s}",
		r.From, r.Nonce,
		r.ConsumedAt.UTC().Format(time.RFC3339),
		r.PruneAfter.UTC().Format(time.RFC3339),
	)
}

// ── Genesis constructors ────────────────────────────────────────────────────── Use DefaultGenesis for the
// standard initial state when no prior nonces need to be restored.
func NewGenesisState(params Params, records []NonceRecord) *GenesisState {
	return &GenesisState{
		Params:       params,
		NonceRecords: records,
	}
}

// DefaultGenesis returns the genesis state used when the module is first
// initialized without an explicit genesis file section.
func DefaultGenesisState() *GenesisState {
	return NewGenesisState(DefaultParams(), []NonceRecord{})
}

// Validate checks all genesis state invariants.
//
// Rules enforced:
//  1. Params are valid.
//  2. Every NonceRecord has a valid address, a 32-byte nonce, and non-zero
//     timestamps.
//  3. No two NonceRecords share the same (from, nonce) pair.
//  4. consumed_at <= prune_after for every record.
//
// Note: we do NOT filter out records whose prune_after is in the past relative
// to any specific time — genesis validation is time-agnostic. The EndBlocker
// will prune them on the first block after the chain starts.
func (gs GenesisState) Validate() error {
	if err := gs.Params.Validate(); err != nil {
		return fmt.Errorf("invalid params: %w", err)
	}

	// (from, nonce) uniqueness set.
	type key struct {
		from  string
		nonce string
	}
	seen := make(map[key]struct{}, len(gs.NonceRecords))

	for i, r := range gs.NonceRecords {
		if err := validateNonceRecord(r); err != nil {
			return fmt.Errorf("nonce_records[%d]: %w", i, err)
		}

		k := key{from: r.From, nonce: fmt.Sprintf("%x", r.Nonce)}
		if _, dup := seen[k]; dup {
			return fmt.Errorf(
				"nonce_records[%d]: duplicate (from=%s, nonce=%x)",
				i, r.From, r.Nonce,
			)
		}
		seen[k] = struct{}{}
	}

	return nil
}

// validateNonceRecord checks a single NonceRecord for internal consistency.
func validateNonceRecord(r NonceRecord) error {
	if r.From == "" {
		return fmt.Errorf("from address must not be empty")
	}

	if _, err := NonceFromBytes(r.Nonce); err != nil {
		return fmt.Errorf("invalid nonce: %w", err)
	}

	zeroTime := time.Time{}
	if r.ConsumedAt.Equal(zeroTime) {
		return fmt.Errorf("consumed_at must be set")
	}
	if r.PruneAfter.Equal(zeroTime) {
		return fmt.Errorf("prune_after must be set")
	}
	if r.PruneAfter.Before(r.ConsumedAt) {
		return fmt.Errorf(
			"prune_after (%s) must not be before consumed_at (%s)",
			r.PruneAfter, r.ConsumedAt,
		)
	}

	return nil
}
