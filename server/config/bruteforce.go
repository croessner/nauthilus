// Copyright (C) 2024 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package config

import (
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/croessner/nauthilus/v4/server/definitions"
)

// BruteForceSection describes the exported BruteForceSection type.
type BruteForceSection struct {
	IPWhitelist                []string           `mapstructure:"ip_allowlist" validate:"omitempty,dive,ip_addr|cidr|managed_list_reference"`
	Buckets                    []BruteForceRule   `mapstructure:"buckets" validate:"required,dive"`
	Learning                   []*RuntimeModule   `mapstructure:"learning" validate:"omitempty,dive"`
	CustomTolerations          []Tolerate         `mapstructure:"custom_tolerations" validate:"omitempty,dive"`
	IPScoping                  IPScoping          `mapstructure:"ip_scoping"`
	AffectedAccounts           AffectedAccounts   `mapstructure:"affected_accounts"`
	Affinity                   BruteForceAffinity `mapstructure:"affinity"`
	SoftWhitelist              SoftWhitelist      `mapstructure:"allowlist"`
	TolerateTTL                time.Duration      `mapstructure:"tolerate_ttl" validate:"omitempty,gt=0,max=8760h"`
	RWPWindow                  time.Duration      `mapstructure:"rwp_window" validate:"omitempty,gt=0,max=8760h"`
	VerificationLeaseTTL       time.Duration      `mapstructure:"verification_lease_ttl" validate:"omitempty,min=1s,max=60s"`
	ScaleFactor                float64            `mapstructure:"scale_factor" validate:"omitempty,min=0.1,max=10"`
	AllowedUniqueWrongPWHashes uint               `mapstructure:"rwp_allowed_unique_hashes" validate:"omitempty,min=1,max=100"`
	ToleratePercent            uint8              `mapstructure:"tolerate_percent" validate:"omitempty,min=0,max=100"`
	MinToleratePercent         uint8              `mapstructure:"min_tolerate_percent" validate:"omitempty,min=0,max=100"`
	MaxToleratePercent         uint8              `mapstructure:"max_tolerate_percent" validate:"omitempty,min=0,max=100"`
	AdaptiveToleration         bool               `mapstructure:"adaptive_toleration"`
	LogHistoryForKnownAccounts bool               `mapstructure:"pw_history_for_known_accounts"`
}

// Defaults of the account-affinity pass-through.
const (
	// DefaultAffinityRetention keeps a network known for longer than the longest common 28-day bucket.
	DefaultAffinityRetention = 45 * 24 * time.Hour

	// DefaultAffinityIPv4CIDR is the IPv4 prefix length that forms one known network.
	DefaultAffinityIPv4CIDR uint = 24

	// DefaultAffinityIPv6CIDR is the IPv6 prefix length that forms one known network.
	DefaultAffinityIPv6CIDR uint = 56

	// DefaultAffinityBudgetWindow is the sliding window of the pass-through failure budgets.
	DefaultAffinityBudgetWindow = 24 * time.Hour

	// DefaultAffinityMaxKnownNetworks bounds the known networks of one login; the oldest are trimmed first.
	DefaultAffinityMaxKnownNetworks uint = 20

	// DefaultAffinityRecordInterval is how often one instance refreshes the same known network of a login.
	DefaultAffinityRecordInterval = time.Hour

	// DefaultAffinityFactFailureBudget bounds the wrong passwords of all logins per known fact value and budget window.
	DefaultAffinityFactFailureBudget uint = 10

	// DefaultAffinityMaxKnownFactValues bounds the known values of one configured fact per login.
	DefaultAffinityMaxKnownFactValues uint = 5

	// DefaultVerificationLeaseTTL bounds how long one request holds the right to verify a credential behind a bucket
	// that is over its limit without an active ban.
	DefaultVerificationLeaseTTL = 5 * time.Second

	// DefaultAffinityLoginFailureBudget bounds the distinct wrong passwords of one login per day through a ban.
	DefaultAffinityLoginFailureBudget uint = 3

	// DefaultAffinityNetworkFailureBudget bounds the wrong passwords of all logins per known client network and day.
	DefaultAffinityNetworkFailureBudget uint = 10
)

// BruteForceAffinity configures the pass-through of an active ban for logins that authenticated successfully from the
// same network before. Those logins get their password verified during the ban, within per-login and per-network
// failure budgets; every other request stays blocked without a credential check.
type BruteForceAffinity struct {
	Facts                []BruteForceAffinityFact `mapstructure:"facts" validate:"omitempty,unique=Fact,dive"`
	Retention            time.Duration            `mapstructure:"retention" validate:"omitempty,min=24h,max=8760h"`
	BudgetWindow         time.Duration            `mapstructure:"budget_window" validate:"omitempty,min=1h,max=720h"`
	RecordInterval       time.Duration            `mapstructure:"record_interval" validate:"omitempty,min=1m,max=24h"`
	LoginFailureBudget   uint                     `mapstructure:"login_failure_budget" validate:"omitempty,min=1,max=100"`
	NetworkFailureBudget uint                     `mapstructure:"network_failure_budget" validate:"omitempty,min=1,max=10000"`
	MaxKnownNetworks     uint                     `mapstructure:"max_known_networks" validate:"omitempty,min=1,max=1000"`
	Enabled              bool                     `mapstructure:"enabled"`
}

// BruteForceAffinityFact keys the pass-through by one server-observed request fact, for example the client ASN of a
// GeoIP plugin. A login that authenticated successfully with a fact value may pass an active ban with the same value
// when none of its known networks matches. When names an authn namespace condition that must hold, with a definite
// true, both for learning and for admitting.
type BruteForceAffinityFact struct {
	Fact           string `mapstructure:"fact" validate:"required,max=255"`
	When           string `mapstructure:"when" validate:"omitempty,max=255"`
	FailureBudget  uint   `mapstructure:"failure_budget" validate:"omitempty,min=1,max=10000"`
	MaxKnownValues uint   `mapstructure:"max_known_values" validate:"omitempty,min=1,max=100"`
}

// GetFailureBudget returns the wrong passwords of all logins per known value of the fact and budget window.
func (f BruteForceAffinityFact) GetFailureBudget() uint {
	return valueOrDefault(f.FailureBudget, DefaultAffinityFactFailureBudget)
}

// GetMaxKnownValues returns how many values of the fact one login keeps.
func (f BruteForceAffinityFact) GetMaxKnownValues() uint {
	return valueOrDefault(f.MaxKnownValues, DefaultAffinityMaxKnownFactValues)
}

// GetAffinityFacts returns the configured affinity facts; the network affinity applies without them.
func (b *BruteForceSection) GetAffinityFacts() []BruteForceAffinityFact {
	if b == nil {
		return nil
	}

	return b.Affinity.Facts
}

// IsAffinityEnabled reports whether the account-affinity pass-through is enabled; it is off by default.
func (b *BruteForceSection) IsAffinityEnabled() bool {
	return b != nil && b.Affinity.Enabled
}

// GetAffinityRetention returns how long a verified success keeps its network known.
func (b *BruteForceSection) GetAffinityRetention() time.Duration {
	return affinityValueOrDefault(b, func(a BruteForceAffinity) time.Duration { return a.Retention },
		DefaultAffinityRetention)
}

// GetAffinityIPv4CIDR returns the IPv4 prefix length of a known network (ip_scoping.affinity_ipv4_cidr).
func (b *BruteForceSection) GetAffinityIPv4CIDR() uint {
	return scopingValueOrDefault(b, func(s IPScoping) uint { return s.AffinityIPv4CIDR }, DefaultAffinityIPv4CIDR)
}

// GetAffinityIPv6CIDR returns the IPv6 prefix length of a known network (ip_scoping.affinity_ipv6_cidr).
func (b *BruteForceSection) GetAffinityIPv6CIDR() uint {
	return scopingValueOrDefault(b, func(s IPScoping) uint { return s.AffinityIPv6CIDR }, DefaultAffinityIPv6CIDR)
}

// GetAffinityLoginFailureBudget returns the budget of distinct wrong passwords of one login per budget window.
func (b *BruteForceSection) GetAffinityLoginFailureBudget() uint {
	return affinityValueOrDefault(b, func(a BruteForceAffinity) uint { return a.LoginFailureBudget },
		DefaultAffinityLoginFailureBudget)
}

// GetAffinityNetworkFailureBudget returns the budget of wrong passwords per known client network and budget window.
func (b *BruteForceSection) GetAffinityNetworkFailureBudget() uint {
	return affinityValueOrDefault(b, func(a BruteForceAffinity) uint { return a.NetworkFailureBudget },
		DefaultAffinityNetworkFailureBudget)
}

// GetAffinityBudgetWindow returns the sliding window of the pass-through failure budgets.
func (b *BruteForceSection) GetAffinityBudgetWindow() time.Duration {
	return affinityValueOrDefault(b, func(a BruteForceAffinity) time.Duration { return a.BudgetWindow },
		DefaultAffinityBudgetWindow)
}

// GetAffinityMaxKnownNetworks returns how many known networks one login keeps.
func (b *BruteForceSection) GetAffinityMaxKnownNetworks() uint {
	return affinityValueOrDefault(b, func(a BruteForceAffinity) uint { return a.MaxKnownNetworks },
		DefaultAffinityMaxKnownNetworks)
}

// GetAffinityRecordInterval returns how often one instance refreshes the same known network of a login.
func (b *BruteForceSection) GetAffinityRecordInterval() time.Duration {
	return affinityValueOrDefault(b, func(a BruteForceAffinity) time.Duration { return a.RecordInterval },
		DefaultAffinityRecordInterval)
}

// GetVerificationLeaseTTL returns how long one request holds the verification lease of a bucket over its limit.
func (b *BruteForceSection) GetVerificationLeaseTTL() time.Duration {
	if b == nil || b.VerificationLeaseTTL <= 0 {
		return DefaultVerificationLeaseTTL
	}

	return b.VerificationLeaseTTL
}

// positiveTuning is the set of value types an unset (zero) tuning knob can fall back from.
type positiveTuning interface {
	~uint | ~int64
}

// affinityValueOrDefault returns one configured affinity value, or fallback when it is unset.
func affinityValueOrDefault[T positiveTuning](b *BruteForceSection, value func(BruteForceAffinity) T, fallback T) T {
	if b == nil {
		return fallback
	}

	return valueOrDefault(value(b.Affinity), fallback)
}

// scopingValueOrDefault returns one configured ip_scoping value, or fallback when it is unset.
func scopingValueOrDefault(b *BruteForceSection, value func(IPScoping) uint, fallback uint) uint {
	if b == nil {
		return fallback
	}

	return valueOrDefault(value(b.IPScoping), fallback)
}

// valueOrDefault returns configured when it is positive and fallback otherwise.
func valueOrDefault[T positiveTuning](configured T, fallback T) T {
	if configured > 0 {
		return configured
	}

	return fallback
}

// DefaultAffectedAccountsRetention is the default minimum time an affected account stays listed after its
// last recorded brute-force activity.
const DefaultAffectedAccountsRetention = 24 * time.Hour

// AffectedAccounts configures the lifecycle of the affected-account management metadata.
type AffectedAccounts struct {
	// CleanupEnabled toggles the background maintenance that ages out stale entries; nil means enabled.
	CleanupEnabled *bool `mapstructure:"cleanup_enabled"`

	// Retention is the minimum visibility after the last recorded activity; 0 means the default.
	Retention time.Duration `mapstructure:"retention" validate:"omitempty,gt=0,max=8760h"`
}

// IPScoping configures how client IPs are normalized/scoped for different contexts.
// This is intentionally generic to allow reuse by tolerations in the future.
type IPScoping struct {
	// RepeatingWrongPasswordIPv6CIDR defines the IPv6 CIDR to use when evaluating/storing
	// password-history for repeating-wrong-password detection. 0 disables special handling (default /128).
	RepeatingWrongPasswordIPv6CIDR uint `mapstructure:"rwp_ipv6_cidr" validate:"omitempty,min=1,max=128"`

	// TolerationsIPv6CIDR defines the IPv6 CIDR to use for tolerations buckets. 0 disables (default /128).
	TolerationsIPv6CIDR uint `mapstructure:"tolerations_ipv6_cidr" validate:"omitempty,min=1,max=128"`

	// AffinityIPv4CIDR is the IPv4 prefix length of one known network of the account affinity (0 = /24).
	AffinityIPv4CIDR uint `mapstructure:"affinity_ipv4_cidr" validate:"omitempty,min=8,max=32"`

	// AffinityIPv6CIDR is the IPv6 prefix length of one known network of the account affinity (0 = /56).
	AffinityIPv6CIDR uint `mapstructure:"affinity_ipv6_cidr" validate:"omitempty,min=16,max=128"`
}

func (b *BruteForceSection) String() string {
	if b == nil {
		return configStringNil
	}

	return fmt.Sprintf("Buckets: %+v, IP-Whitelist: %+v", b.Buckets, b.IPWhitelist)
}

// LearnFromControl checks if the given runtimeModule is present in the Learning slice of the BruteForceSection.
// It returns true if the runtimeModule is found, otherwise false.
func (b *BruteForceSection) LearnFromControl(input string) bool {
	if b == nil {
		return false
	}

	if b.Learning == nil {
		return false
	}

	if len(b.Learning) == 0 {
		return false
	}

	for _, runtimeModule := range b.Learning {
		if input == runtimeModule.Get() {
			return true
		}
	}

	return false
}

// retiredLearningWarnings reports learning sources that are still accepted but have no effect. A request rejected by
// an active ban never had its password verified, so it is never counted and brute_force learning is retired.
func (b *BruteForceSection) retiredLearningWarnings() []string {
	if !b.LearnFromControl(definitions.ControlBruteForce) {
		return nil
	}

	return []string{
		"auth.controls.brute_force.learning: '" + definitions.ControlBruteForce + "' is retired and has no effect; " +
			"requests rejected by an active ban are never counted; remove the entry",
	}
}

// GetToleratePercent retrieves the ToleratePercent value from the BruteForceSection instance. Returns 0 if the receiver is nil.
func (b *BruteForceSection) GetToleratePercent() uint8 {
	if b == nil {
		return 0
	}

	return b.ToleratePercent
}

// GetTolerateTTL retrieves the TolerateTTL value from the BruteForceSection instance. Returns 0 if the receiver is nil.
func (b *BruteForceSection) GetTolerateTTL() time.Duration {
	if b == nil {
		return 0
	}

	return b.TolerateTTL
}

// GetCustomTolerations returns the CustomTolerations slice from the BruteForceSection. Returns an empty slice if the receiver is nil.
func (b *BruteForceSection) GetCustomTolerations() []Tolerate {
	if b == nil {
		return []Tolerate{}
	}

	return b.CustomTolerations
}

// GetAdaptiveToleration retrieves the AdaptiveToleration value from the BruteForceSection instance.
// Returns false if the receiver is nil.
func (b *BruteForceSection) GetAdaptiveToleration() bool {
	if b == nil {
		return false
	}

	return b.AdaptiveToleration
}

// GetMinToleratePercent retrieves the MinToleratePercent value from the BruteForceSection instance.
// Returns 10 as default if not set or if the receiver is nil.
func (b *BruteForceSection) GetMinToleratePercent() uint8 {
	if b == nil {
		return 10
	}

	if b.MinToleratePercent == 0 {
		return 10 // Default value
	}

	return b.MinToleratePercent
}

// GetMaxToleratePercent retrieves the MaxToleratePercent value from the BruteForceSection instance.
// Returns 50 as default if not set or if the receiver is nil.
func (b *BruteForceSection) GetMaxToleratePercent() uint8 {
	if b == nil {
		return 50
	}

	if b.MaxToleratePercent == 0 {
		return 50 // Default value
	}

	return b.MaxToleratePercent
}

// GetScaleFactor retrieves the ScaleFactor value from the BruteForceSection instance.
// Returns 1.0 as default if not set or if the receiver is nil.
func (b *BruteForceSection) GetScaleFactor() float64 {
	if b == nil {
		return 1.0
	}

	if b.ScaleFactor == 0 {
		return 1.0 // Default value
	}

	return b.ScaleFactor
}

// GetSoftWhitelist retrieves the SoftWhitelist from the BruteForceSection.
// Returns an empty map if the BruteForceSection is nil.
func (b *BruteForceSection) GetSoftWhitelist() SoftWhitelist {
	if b == nil {
		return map[string][]string{}
	}

	return b.SoftWhitelist
}

// GetIPWhitelist retrieves the IP whitelist from the BruteForceSection.
// Returns an empty slice if the BruteForceSection is nil.
func (b *BruteForceSection) GetIPWhitelist() []string {
	if b == nil {
		return []string{}
	}

	return b.IPWhitelist
}

// GetBuckets retrieves the list of brute force rules from the BruteForceSection.
// Returns an empty slice if the BruteForceSection is nil.
func (b *BruteForceSection) GetBuckets() []BruteForceRule {
	if b == nil {
		return []BruteForceRule{}
	}

	return b.Buckets
}

// GetIPScoping returns the IPScoping settings or a zero-value if not present.
func (b *BruteForceSection) GetIPScoping() IPScoping {
	if b == nil {
		return IPScoping{}
	}

	return b.IPScoping
}

// GetPWHistKnownAccountsOnlyOnAlreadyTriggered returns whether per-account PW_HIST should be limited
// to known accounts (no username fallback) when a request is already cached-blocked.
func (b *BruteForceSection) GetPWHistKnownAccountsOnlyOnAlreadyTriggered() bool {
	if b == nil {
		return false
	}

	return b.LogHistoryForKnownAccounts
}

// GetRWPIPv6CIDR returns the CIDR to use for IPv6 in the repeating-wrong-password context (0 disables).
func (b *BruteForceSection) GetRWPIPv6CIDR() uint {
	if b == nil {
		return 0
	}

	return b.IPScoping.RepeatingWrongPasswordIPv6CIDR
}

// GetTolerationsIPv6CIDR returns the CIDR to use for IPv6 in the tolerations context (0 disables).
func (b *BruteForceSection) GetTolerationsIPv6CIDR() uint {
	if b == nil {
		return 0
	}

	return b.IPScoping.TolerationsIPv6CIDR
}

// GetRWPAllowedUniqueHashes returns the maximum number of recorded failed hashes retained for repeat detection.
// Defaults to 3 if not set or if the receiver is nil.
func (b *BruteForceSection) GetRWPAllowedUniqueHashes() uint {
	if b == nil {
		return 3
	}

	if b.AllowedUniqueWrongPWHashes == 0 {
		return 3
	}

	return b.AllowedUniqueWrongPWHashes
}

// GetAffectedAccountsRetention returns the configured minimum visibility of an affected account.
func (b *BruteForceSection) GetAffectedAccountsRetention() time.Duration {
	if b == nil || b.AffectedAccounts.Retention <= 0 {
		return DefaultAffectedAccountsRetention
	}

	return b.AffectedAccounts.Retention
}

// IsAffectedAccountsCleanupEnabled reports whether stale affected accounts are aged out; it defaults to true.
func (b *BruteForceSection) IsAffectedAccountsCleanupEnabled() bool {
	if b == nil || b.AffectedAccounts.CleanupEnabled == nil {
		return true
	}

	return *b.AffectedAccounts.CleanupEnabled
}

// GetRWPWindow returns the time window for recognizing previously recorded failed password hashes.
// Defaults to 15 minutes if not set or invalid.
func (b *BruteForceSection) GetRWPWindow() time.Duration {
	if b == nil {
		return 15 * time.Minute
	}

	if b.RWPWindow <= 0 {
		return 15 * time.Minute
	}

	return b.RWPWindow
}

// Tolerate represents a configuration item for toleration settings based on IP, percentage, and Time-to-Live (TTL).
type Tolerate struct {
	IPAddress          string        `mapstructure:"ip_address" validate:"required,ip_addr|cidr"`
	TolerateTTL        time.Duration `mapstructure:"tolerate_ttl" validate:"required,gt=0,max=8760h"`
	ScaleFactor        float64       `mapstructure:"scale_factor" validate:"omitempty,min=0.1,max=10"`
	ToleratePercent    uint8         `mapstructure:"tolerate_percent" validate:"required,min=0,max=100"`
	MinToleratePercent uint8         `mapstructure:"min_tolerate_percent" validate:"omitempty,min=0,max=100"`
	MaxToleratePercent uint8         `mapstructure:"max_tolerate_percent" validate:"omitempty,min=0,max=100"`
	AdaptiveToleration bool          `mapstructure:"adaptive_toleration"`
}

// GetIPAddress retrieves the IP address from the Tolerate configuration.
// Returns an empty string if the Tolerate is nil.
func (t *Tolerate) GetIPAddress() string {
	if t == nil {
		return ""
	}

	return t.IPAddress
}

// GetToleratePercent retrieves the tolerate percent value from the Tolerate configuration.
// Returns 0 if the Tolerate is nil.
func (t *Tolerate) GetToleratePercent() uint8 {
	if t == nil {
		return 0
	}

	return t.ToleratePercent
}

// GetTolerateTTL retrieves the tolerate TTL duration from the Tolerate configuration.
// Returns 0 if the Tolerate is nil.
func (t *Tolerate) GetTolerateTTL() time.Duration {
	if t == nil {
		return 0
	}

	return t.TolerateTTL
}

// GetAdaptiveToleration checks if adaptive toleration is enabled in the Tolerate configuration.
// Returns false if the Tolerate is nil.
func (t *Tolerate) GetAdaptiveToleration() bool {
	if t == nil {
		return false
	}

	return t.AdaptiveToleration
}

// GetMinToleratePercent retrieves the minimum tolerate percent value from the Tolerate configuration.
// Returns 10 as default if not set or if the Tolerate is nil.
func (t *Tolerate) GetMinToleratePercent() uint8 {
	if t == nil {
		return 10
	}

	if t.MinToleratePercent == 0 {
		return 10 // Default value
	}

	return t.MinToleratePercent
}

// GetMaxToleratePercent retrieves the maximum tolerate percent value from the Tolerate configuration.
// Returns 50 as default if not set or if the Tolerate is nil.
func (t *Tolerate) GetMaxToleratePercent() uint8 {
	if t == nil {
		return 50
	}

	if t.MaxToleratePercent == 0 {
		return 50 // Default value
	}

	return t.MaxToleratePercent
}

// GetScaleFactor retrieves the scale factor value from the Tolerate configuration.
// Returns 1.0 as default if not set or if the Tolerate is nil.
func (t *Tolerate) GetScaleFactor() float64 {
	if t == nil {
		return 1.0
	}

	if t.ScaleFactor == 0 {
		return 1.0 // Default value
	}

	return t.ScaleFactor
}

// BruteForceRule is the definition of a brute force rule as defined in the configuration file. See the markdown
// documentation for a description of the field names.
type BruteForceRule struct {
	FilterByProtocol []string      `mapstructure:"filter_by_protocol" validate:"omitempty"`
	FilterByOIDCCID  []string      `mapstructure:"filter_by_oidc_cid" validate:"omitempty"`
	FilterByTenant   []string      `mapstructure:"filter_by_tenant" validate:"omitempty"`
	Name             string        `mapstructure:"name" validate:"required"`
	Period           time.Duration `mapstructure:"period" validate:"required,gt=0,max=8760h"`
	BanTime          time.Duration `mapstructure:"ban_time" validate:"omitempty,gt=0,max=8760h"`
	CIDR             uint          `mapstructure:"cidr" validate:"required,min=1,max=128"`
	FailedRequests   uint          `mapstructure:"failed_requests" validate:"required,min=1"`
	IPv4             bool          `mapstructure:"ipv4"`
	IPv6             bool          `mapstructure:"ipv6"`
}

func (b *BruteForceRule) String() string {
	if b == nil {
		return configStringNil
	}

	return fmt.Sprintf("Name: %s, Period: %s, BanTime: %s, CIDR: %d, IPv4: %t, IPv6: %t, FailedRequests: %d", b.Name, b.Period, b.GetBanTime(), b.CIDR, b.IPv4, b.IPv6, b.FailedRequests)
}

// GetName retrieves the name of the brute force rule.
// Returns an empty string if the BruteForceRule is nil.
func (b *BruteForceRule) GetName() string {
	if b == nil {
		return ""
	}

	return b.Name
}

// GetBanTime retrieves the ban duration for the brute force rule.
// Returns DefaultBanTime (8h) if the BruteForceRule is nil or BanTime is not set.
func (b *BruteForceRule) GetBanTime() time.Duration {
	if b == nil || b.BanTime == 0 {
		return definitions.DefaultBanTime
	}

	return b.BanTime
}

// GetPeriod retrieves the period duration for the brute force rule.
// Returns 0 if the BruteForceRule is nil.
func (b *BruteForceRule) GetPeriod() time.Duration {
	if b == nil {
		return 0
	}

	return b.Period
}

// GetCIDR retrieves the CIDR value for the brute force rule.
// Returns 0 if the BruteForceRule is nil.
func (b *BruteForceRule) GetCIDR() uint {
	if b == nil {
		return 0
	}

	return b.CIDR
}

// IsIPv4 checks if the brute force rule is configured for IPv4.
// Returns false if the BruteForceRule is nil.
func (b *BruteForceRule) IsIPv4() bool {
	if b == nil {
		return false
	}

	return b.IPv4
}

// IsIPv6 checks if the brute force rule is configured for IPv6.
// Returns false if the BruteForceRule is nil.
func (b *BruteForceRule) IsIPv6() bool {
	if b == nil {
		return false
	}

	return b.IPv6
}

// GetFailedRequests retrieves the number of failed requests threshold for the brute force rule.
// Returns 0 if the BruteForceRule is nil.
func (b *BruteForceRule) GetFailedRequests() uint {
	if b == nil {
		return 0
	}

	return b.FailedRequests
}

// GetFilterByProtocol retrieves the list of protocols to filter by for the brute force rule.
// Returns an empty slice if the BruteForceRule is nil.
func (b *BruteForceRule) GetFilterByProtocol() []string {
	if b == nil {
		return []string{}
	}

	return b.FilterByProtocol
}

// GetFilterByOIDCCID retrieves the list of OIDC client IDs to filter by for the brute force rule.
// Returns an empty slice if the BruteForceRule is nil.
func (b *BruteForceRule) GetFilterByOIDCCID() []string {
	if b == nil {
		return []string{}
	}

	return b.FilterByOIDCCID
}

// GetFilterByTenant retrieves the list of tenants to filter by for the brute force rule; "default" names the
// default tenant. Returns an empty slice if the BruteForceRule is nil.
func (b *BruteForceRule) GetFilterByTenant() []string {
	if b == nil {
		return []string{}
	}

	return b.FilterByTenant
}

// MatchesFilters reports whether the protocol, OIDC client ID and tenant filters admit a request context. A protocol
// or OIDC client ID filter applies only when the request carries that value; the tenant filter always applies,
// because a request without a tenant belongs to the default tenant.
func (b *BruteForceRule) MatchesFilters(protocol string, oidcCID string, tenant string) bool {
	if b == nil {
		return false
	}

	return matchesOptionalFilter(b.FilterByProtocol, protocol) &&
		matchesOptionalFilter(b.FilterByOIDCCID, oidcCID) &&
		matchesOptionalFilter(b.FilterByTenant, EffectiveTenantName(tenant))
}

// matchesOptionalFilter admits value when the filter is empty, the value is unknown, or the filter lists it.
func matchesOptionalFilter(filter []string, value string) bool {
	return len(filter) == 0 || value == "" || slices.Contains(filter, value)
}

// MatchesContext returns true if the rule is applicable for the given request context.
// It applies the protocol, OIDC client ID and tenant filters (see MatchesFilters) and validates the IP family
// (IPv4/IPv6) against the rule.
func (b *BruteForceRule) MatchesContext(protocol string, oidcCID string, tenant string, ip net.IP) bool {
	if b == nil || ip == nil {
		return false
	}

	if !b.MatchesFilters(protocol, oidcCID, tenant) {
		return false
	}

	// IP family
	if ip.To4() != nil {
		return b.IPv4
	}

	if ip.To16() != nil {
		return b.IPv6
	}

	return false
}
