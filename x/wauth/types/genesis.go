package types

import (
	"fmt"
	"time"
)

// String implements proto Stringer for NonceRecord (gogoproto_stringer=false).
func (r NonceRecord) String() string {
	return fmt.Sprintf(
		"NonceRecord{From:%s Nonce:%x ConsumedAt:%s PruneAfter:%s}",
		r.From, r.Nonce,
		r.ConsumedAt.UTC().Format(time.RFC3339),
		r.PruneAfter.UTC().Format(time.RFC3339),
	)
}

// NewGenesisState returns genesis state with the given params and records.
func NewGenesisState(params Params, records []NonceRecord) *GenesisState {
	return &GenesisState{
		Params:       params,
		NonceRecords: records,
	}
}

// DefaultGenesisState returns default genesis (params only, no nonce rows).
func DefaultGenesisState() *GenesisState {
	return NewGenesisState(DefaultParams(), []NonceRecord{})
}

// Validate checks params, each nonce record, and (from,nonce) uniqueness.
// Past prune_after is allowed; EndBlock will prune after start.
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
