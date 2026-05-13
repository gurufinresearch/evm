package types

import (
	"fmt"
	"reflect"

	sdk "github.com/cosmos/cosmos-sdk/types"
)

// Default parameter values.
const (
	// DefaultMaxValidWindowSeconds is the default max (valid_before - valid_after), 1h.
	DefaultMaxValidWindowSeconds = int64(3600)

	// DefaultNoncePruneGracePeriodSeconds is added to valid_before for prune_after (10m).
	DefaultNoncePruneGracePeriodSeconds = int64(600)
)

// NewParams constructs a Params with explicit values.
func NewParams(
	maxValidWindowSeconds int64,
	noncePruneGracePeriodSeconds int64,
	enabledDenoms []string,
) Params {
	return Params{
		MaxValidWindowSeconds:        maxValidWindowSeconds,
		NoncePruneGracePeriodSeconds: noncePruneGracePeriodSeconds,
		EnabledDenoms:                enabledDenoms,
	}
}

// DefaultParams returns the default module parameters used at genesis.
func DefaultParams() Params {
	return NewParams(
		DefaultMaxValidWindowSeconds,
		DefaultNoncePruneGracePeriodSeconds,
		[]string{}, // empty allowlist means all denoms
	)
}

// Validate checks params (genesis and MsgUpdateParams).
func (p Params) Validate() error {
	if err := validateMaxValidWindowSeconds(p.MaxValidWindowSeconds); err != nil {
		return err
	}
	if err := validateNoncePruneGracePeriodSeconds(p.NoncePruneGracePeriodSeconds); err != nil {
		return err
	}
	if err := validateEnabledDenoms(p.EnabledDenoms); err != nil {
		return err
	}
	return nil
}

// IsDenomAllowed reports whether denom is allowed (empty EnabledDenoms allows all).
func (p Params) IsDenomAllowed(denom string) bool {
	if len(p.EnabledDenoms) == 0 {
		return true
	}
	for _, d := range p.EnabledDenoms {
		if d == denom {
			return true
		}
	}
	return false
}

func (p Params) String() string {
	return fmt.Sprintf("MaxValidWindowSeconds: %d, NoncePruneGracePeriodSeconds: %d, EnabledDenoms: %v", p.MaxValidWindowSeconds, p.NoncePruneGracePeriodSeconds, p.EnabledDenoms)
}

func (p Params) Equal(other Params) bool {
	return p.MaxValidWindowSeconds == other.MaxValidWindowSeconds &&
		p.NoncePruneGracePeriodSeconds == other.NoncePruneGracePeriodSeconds &&
		reflect.DeepEqual(p.EnabledDenoms, other.EnabledDenoms)
}

func validateMaxValidWindowSeconds(v int64) error {
	if v <= 0 {
		return fmt.Errorf("max_valid_window_seconds must be positive, got %d", v)
	}
	// Hard cap 30d to catch misconfiguration.
	if v > 86400*30 {
		return fmt.Errorf(
			"max_valid_window_seconds %d exceeds maximum allowed (30 days = %d)",
			v, 86400*30,
		)
	}
	return nil
}

func validateNoncePruneGracePeriodSeconds(v int64) error {
	if v < 0 {
		return fmt.Errorf(
			"nonce_prune_grace_period_seconds must be non-negative, got %d", v,
		)
	}
	return nil
}

func validateEnabledDenoms(denoms []string) error {
	seen := make(map[string]struct{}, len(denoms))
	for _, d := range denoms {
		if err := sdk.ValidateDenom(d); err != nil {
			return fmt.Errorf("invalid denom %q in enabled_denoms: %w", d, err)
		}
		if _, dup := seen[d]; dup {
			return fmt.Errorf("duplicate denom %q in enabled_denoms", d)
		}
		seen[d] = struct{}{}
	}
	return nil
}
