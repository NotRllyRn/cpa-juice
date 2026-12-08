package juice

import (
	"math"
	"sort"
	"sync"
	"time"
)

type HealthState string

const (
	StateUnknown            HealthState = "unknown"
	StateAvailable          HealthState = "available"
	StateHeld               HealthState = "held"
	StateExhausted          HealthState = "exhausted"
	StateConcurrencyLimited HealthState = "concurrency_limited"
	StateDisabled           HealthState = "disabled"
	StateUnauthorized       HealthState = "unauthorized"
)

type AccountState struct {
	AuthID                string      `json:"auth_id"`
	Label                 string      `json:"label,omitempty"`
	KeyPrefix             string      `json:"key_prefix,omitempty"`
	State                 HealthState `json:"state"`
	Enabled               bool        `json:"enabled"`
	BalanceUSD            float64     `json:"balance_usd"`
	AvailableUSD          float64     `json:"available_usd"`
	HeldUSD               float64     `json:"held_usd"`
	InFlightDesigns       int         `json:"in_flight_designs"`
	LocalReservations     int         `json:"local_reservations"`
	EstimatedPerDesignUSD float64     `json:"estimated_per_design_usd"`
	DesignsLeft           int         `json:"designs_left"`
	BillingExempt         bool        `json:"billing_exempt"`
	ActiveJobs            int         `json:"active_jobs"`
	MaxActiveJobs         int         `json:"max_active_jobs"`
	LastCheckedAt         time.Time   `json:"last_checked_at,omitempty"`
	CooldownUntil         time.Time   `json:"cooldown_until,omitempty"`
	LastError             string      `json:"last_error,omitempty"`
}

type reservationEntry struct {
	epoch       uint64
	credVersion uint64
	startedAt   time.Time
	acceptedAt  time.Time // zero while POST /v1/generations is still pending
}

type accountRecord struct {
	state                    AccountState
	keyFingerprint           string
	credVersion              uint64
	bornAtPruneSeq           uint64
	watermark                time.Time // unified monotonic watermark across snapshots, errors, invalidations, and releases
	lastVerifiedAt           time.Time // timestamp of last verified RecordAccount/RecordAPIError (not provisional adoption)
	serverCooldownUntil      time.Time
	pendingRegistrationUntil time.Time // grace window after handleAddAccount before CPA watcher ingests file
	hasAccountSnapshot       bool      // true once RecordAccount succeeded for the current credVersion
	needsReconcile           bool      // true after ambiguous create/snapshot overlap until a fresh RecordAccount arrives
	prunedPending            bool      // removed/disabled in CPA while an in-flight reservation finishes; excluded from Summary
	reservations             map[string]*reservationEntry
}

type PoolSummary struct {
	RoutingStrategy   string         `json:"routing_strategy"`
	ConfigError       string         `json:"config_error,omitempty"`
	TotalAccounts     int            `json:"total_accounts"`
	AvailableAccounts int            `json:"available_accounts"`
	HeldAccounts      int            `json:"held_accounts"`
	ExhaustedAccounts int            `json:"exhausted_accounts"`
	TotalBalanceUSD   float64        `json:"total_balance_usd"`
	TotalAvailableUSD float64        `json:"total_available_usd"`
	TotalHeldUSD      float64        `json:"total_held_usd"`
	TotalDesignsLeft  int            `json:"total_designs_left"`
	TotalActiveJobs   int            `json:"total_active_jobs"`
	Accounts          []AccountState `json:"accounts"`
}

type Candidate struct {
	AuthID   string
	Priority int
	Status   string
}

type PickResult struct {
	AuthID            string
	Handled           bool
	Reject            bool
	RejectCode        string
	RejectReason      string
	HTTPStatus        int
	RetryAfterSeconds int
	ExcludeCandidates []string
}

type WriteFence struct {
	Epoch             uint64
	CredVersion       uint64
	PruneSeq          uint64
	ListSeq           uint64
	ObservedTombstone bool
	StartedAt         time.Time
	CheckedAt         time.Time // optional observation timestamp for LastCheckedAt when earlier than StartedAt
}

type Tracker struct {
	mu               sync.RWMutex
	cfg              Config
	accounts         map[string]*accountRecord
	tombstones       map[string]uint64
	epoch            uint64
	pruneSeq         uint64
	inventoryVersion uint64
	lastListSeq      uint64
	savesInFlight    int
	rrCursor         uint64
	configError      string
}

func NewTracker(cfg Config) *Tracker {
	return &Tracker{
		cfg:              cfg,
		accounts:         make(map[string]*accountRecord),
		tombstones:       make(map[string]uint64),
		epoch:            1,
		inventoryVersion: 1,
	}
}

func (t *Tracker) UpdateConfig(cfg Config, configErr string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.configError = configErr
	if t.cfg.BaseURL != cfg.BaseURL {
		t.accounts = make(map[string]*accountRecord)
		t.tombstones = make(map[string]uint64)
		t.epoch++
	}
	t.cfg = cfg
}

func (t *Tracker) SetConfigError(configErr string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.configError = configErr
}

func (t *Tracker) Epoch() uint64 {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.epoch
}

// BeginInventorySnapshot captures the inventory version, assigns a monotonic
// listing sequence, and reports whether any save is currently in flight.
func (t *Tracker) BeginInventorySnapshot() (invVersion uint64, listSeq uint64, savesActive bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.lastListSeq++
	return t.inventoryVersion, t.lastListSeq, t.savesInFlight > 0
}

func (t *Tracker) BeginSave() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.savesInFlight++
	t.inventoryVersion++
}

func (t *Tracker) EndSave() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.savesInFlight > 0 {
		t.savesInFlight--
	}
	t.inventoryVersion++
}

// RecordAuthoritativeKey adopts a key fingerprint from an authoritative CPA
// lifecycle source (auth.parse or handleAddAccount), bumping credVersion on rotation.
func (t *Tracker) RecordAuthoritativeKey(authID, fingerprint string, now time.Time) (Config, WriteFence) {
	t.mu.Lock()
	defer t.mu.Unlock()
	rec := t.getOrCreateLocked(authID)
	if fingerprint != "" && rec.keyFingerprint != "" && rec.keyFingerprint != fingerprint {
		rec.credVersion++
		rec.keyFingerprint = fingerprint
		rec.serverCooldownUntil = time.Time{}
		rec.hasAccountSnapshot = false
		rec.needsReconcile = false
		rec.watermark = now
		rec.state = AccountState{
			AuthID: authID,
			Label:  rec.state.Label,
			State:  StateUnknown,
		}
	} else if fingerprint != "" && rec.keyFingerprint == "" {
		rec.keyFingerprint = fingerprint
	}
	return t.cfg, WriteFence{
		Epoch:       t.epoch,
		CredVersion: rec.credVersion,
		PruneSeq:    t.pruneSeq,
		StartedAt:   now,
	}
}

// IsCurrentKey reports whether authID is currently tracked with the given key
// fingerprint in the expected epoch (if non-zero).
func (t *Tracker) IsCurrentKey(authID, fingerprint string, expectedEpoch uint64) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if expectedEpoch != 0 && expectedEpoch != t.epoch {
		return false
	}
	rec, ok := t.accounts[authID]
	if !ok {
		return false
	}
	return fingerprint != "" && rec.keyFingerprint == fingerprint
}

// GetForKey atomically verifies that authID still matches fingerprint and
// expectedEpoch and returns its effective AccountState under a single lock.
func (t *Tracker) GetForKey(authID, fingerprint string, expectedEpoch uint64, now time.Time) (AccountState, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if expectedEpoch != 0 && expectedEpoch != t.epoch {
		return AccountState{}, false
	}
	rec, ok := t.accounts[authID]
	if !ok || fingerprint == "" || rec.keyFingerprint != fingerprint {
		return AccountState{}, false
	}
	return t.effectiveStateLocked(rec, now), true
}

// GetVerifiedForFence atomically verifies that authID matches fingerprint,
// fence.Epoch, fence.CredVersion, and the prune fence AND already holds a
// verified get_account snapshot (preventing unverified zero quota after
// A->B->A rotation, 429-only records, or mid-fetch prune).
func (t *Tracker) GetVerifiedForFence(authID, fingerprint string, fence WriteFence, now time.Time) (AccountState, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if fence.Epoch != 0 && fence.Epoch != t.epoch {
		return AccountState{}, false
	}
	if t.isFencedByPruneLocked(authID, fence) {
		return AccountState{}, false
	}
	rec, ok := t.accounts[authID]
	if !ok || rec.prunedPending || fingerprint == "" || rec.keyFingerprint != fingerprint {
		return AccountState{}, false
	}
	if fence.CredVersion != 0 && rec.credVersion != fence.CredVersion {
		return AccountState{}, false
	}
	if !rec.hasAccountSnapshot || rec.lastVerifiedAt.IsZero() || rec.state.State == StateUnknown {
		return AccountState{}, false
	}
	return t.effectiveStateLocked(rec, now), true
}

// PeekObservation captures (Config, WriteFence, matched) WITHOUT creating or
// mutating any account record. Use when a subsequent validation step (such as
// an on-disk file check) may reject the request before touching pool state.
func (t *Tracker) PeekObservation(authID, fingerprint string, now time.Time) (Config, WriteFence, bool) {
	cfg, fence, matched, _ := t.PeekObservationWithExists(authID, fingerprint, now)
	return cfg, fence, matched
}

// PeekObservationWithExists is like PeekObservation and also reports whether
// authID currently has an active record in the tracker.
func (t *Tracker) PeekObservationWithExists(authID, fingerprint string, now time.Time) (Config, WriteFence, bool, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	rec, exists := t.accounts[authID]
	if !exists {
		if tombSeq, deleted := t.tombstones[authID]; deleted {
			return t.cfg, WriteFence{
				Epoch:             t.epoch,
				CredVersion:       0,
				PruneSeq:          tombSeq - 1,
				ObservedTombstone: true,
				StartedAt:         now,
			}, false, false
		}
		return t.cfg, WriteFence{
			Epoch:       t.epoch,
			CredVersion: 0,
			PruneSeq:    t.pruneSeq,
			StartedAt:   now,
		}, true, false
	}
	if fingerprint != "" && rec.keyFingerprint != "" && rec.keyFingerprint != fingerprint {
		return t.cfg, WriteFence{
			Epoch:       t.epoch,
			CredVersion: rec.credVersion,
			PruneSeq:    t.pruneSeq,
			StartedAt:   now,
		}, false, true
	}
	return t.cfg, WriteFence{
		Epoch:       t.epoch,
		CredVersion: rec.credVersion,
		PruneSeq:    t.pruneSeq,
		StartedAt:   now,
	}, true, true
}

// BeginObservation captures (Config, WriteFence) for an execution or quota read.
// Unlike RecordAuthoritativeKey, it does NOT undo a rotation when a delayed
// caller arrives holding an older fingerprint, and does NOT resurrect a pruned
// tombstoned account without host-inventory verification.
func (t *Tracker) BeginObservation(authID, fingerprint string, now time.Time) (Config, WriteFence, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	rec, exists := t.accounts[authID]
	if !exists {
		if tombSeq, deleted := t.tombstones[authID]; deleted {
			return t.cfg, WriteFence{
				Epoch:             t.epoch,
				CredVersion:       0,
				PruneSeq:          tombSeq - 1,
				ObservedTombstone: true,
				StartedAt:         now,
			}, false
		}
		rec = t.getOrCreateLocked(authID)
	}
	if fingerprint != "" {
		if rec.keyFingerprint == "" {
			rec.keyFingerprint = fingerprint
		} else if rec.keyFingerprint != fingerprint {
			// Stale caller or committed rotation not yet adopted: do not clear
			// the current wallet; return matched=false with current fence.
			return t.cfg, WriteFence{
				Epoch:       t.epoch,
				CredVersion: rec.credVersion,
				PruneSeq:    t.pruneSeq,
				StartedAt:   now,
			}, false
		}
	}
	return t.cfg, WriteFence{
		Epoch:       t.epoch,
		CredVersion: rec.credVersion,
		PruneSeq:    t.pruneSeq,
		StartedAt:   now,
	}, true
}

// BeginRefreshObservation captures a read-only pre-fence for background/manual
// reconciliation WITHOUT creating an account record, and rejects stale listings
// once a newer inventory snapshot has started.
func (t *Tracker) BeginRefreshObservation(authID string, expectedListSeq uint64, now time.Time) (WriteFence, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if expectedListSeq != 0 && expectedListSeq != t.lastListSeq {
		return WriteFence{}, false
	}
	var credVer uint64
	if rec, ok := t.accounts[authID]; ok {
		credVer = rec.credVersion
	}
	return WriteFence{
		Epoch:       t.epoch,
		CredVersion: credVer,
		PruneSeq:    t.pruneSeq,
		ListSeq:     expectedListSeq,
		StartedAt:   now,
	}, true
}

// AdoptKeyWithFence validates that a delayed host.auth.get read has not been
// superseded by a newer epoch, inventory listing, prune, credential version,
// or watermark before adopting its fingerprint during reconciliation.
func (t *Tracker) AdoptKeyWithFence(authID, fingerprint string, preFence WriteFence, now time.Time) (Config, WriteFence, bool) {
	return t.adoptKeyWithFence(authID, fingerprint, preFence, false, now)
}

// AdoptVerifiedKey adopts a fingerprint after the caller confirmed it is present
// in CPA's committed auth store. Unlike AdoptKeyWithFence, it allows recreating
// a tombstoned authID ONLY if no newer prune occurred since BeginObservation.
func (t *Tracker) AdoptVerifiedKey(authID, fingerprint string, preFence WriteFence, now time.Time) (Config, WriteFence, bool) {
	return t.adoptKeyWithFence(authID, fingerprint, preFence, true, now)
}

func (t *Tracker) adoptKeyWithFence(authID, fingerprint string, preFence WriteFence, allowRecreateTombstone bool, now time.Time) (Config, WriteFence, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if preFence.Epoch != 0 && preFence.Epoch != t.epoch {
		return t.cfg, WriteFence{}, false
	}
	if preFence.ListSeq != 0 && preFence.ListSeq != t.lastListSeq {
		return t.cfg, WriteFence{}, false
	}
	if t.isFencedByPruneLocked(authID, preFence) {
		// Allow recreating a tombstoned authID ONLY when the caller verified it
		// is committed in CPA, the fence specifically observed that tombstone
		// (not a live pre-prune credential), and this authID was not pruned again.
		_, exists := t.accounts[authID]
		tombSeq, deleted := t.tombstones[authID]
		if !allowRecreateTombstone || !preFence.ObservedTombstone || exists || !deleted || preFence.PruneSeq != tombSeq-1 {
			return t.cfg, WriteFence{}, false
		}
	}
	// Only bump inventoryVersion when adopting outside a reconciliation listing
	// (ListSeq == 0) so reconciliation discovering an untracked account from its
	// own listing does not prevent its own Prune from removing deleted accounts.
	rec := t.getOrCreateWithBumpLocked(authID, preFence.ListSeq == 0)
	if preFence.CredVersion == 0 && rec.keyFingerprint != "" && rec.keyFingerprint != fingerprint {
		return t.cfg, WriteFence{}, false
	}
	if preFence.CredVersion != 0 && preFence.CredVersion < rec.credVersion {
		return t.cfg, WriteFence{}, false
	}
	if !preFence.StartedAt.IsZero() && !rec.watermark.IsZero() && preFence.StartedAt.Before(rec.watermark) {
		return t.cfg, WriteFence{}, false
	}
	if fingerprint != "" && rec.keyFingerprint != "" && rec.keyFingerprint != fingerprint {
		rec.credVersion++
		rec.keyFingerprint = fingerprint
		rec.serverCooldownUntil = time.Time{}
		rec.hasAccountSnapshot = false
		rec.needsReconcile = false
		rec.prunedPending = false
		rec.watermark = now
		rec.state = AccountState{
			AuthID: authID,
			Label:  rec.state.Label,
			State:  StateUnknown,
		}
	} else if fingerprint != "" && rec.keyFingerprint == "" {
		rec.keyFingerprint = fingerprint
		rec.prunedPending = false
		if now.After(rec.watermark) {
			rec.watermark = now
		}
	} else {
		rec.prunedPending = false
	}
	return t.cfg, WriteFence{
		Epoch:       t.epoch,
		CredVersion: rec.credVersion,
		PruneSeq:    t.pruneSeq,
		StartedAt:   now,
	}, true
}

// RecordAccount records a verified get_account snapshot and returns (state, accepted).
func (t *Tracker) RecordAccount(authID, label, keyPrefix, fingerprint string, snap AccountSnapshot, fence WriteFence, now time.Time) (AccountState, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if fence.Epoch != 0 && fence.Epoch != t.epoch {
		return AccountState{AuthID: authID, State: StateUnknown}, false
	}
	if t.isFencedByPruneLocked(authID, fence) {
		if rec, ok := t.accounts[authID]; ok {
			return t.effectiveStateLocked(rec, now), false
		}
		return AccountState{AuthID: authID, State: StateUnknown}, false
	}

	rec := t.getOrCreateLocked(authID)
	if fence.CredVersion != 0 && fence.CredVersion < rec.credVersion {
		return t.effectiveStateLocked(rec, now), false
	}
	if fingerprint != "" && rec.keyFingerprint != "" && rec.keyFingerprint != fingerprint {
		return t.effectiveStateLocked(rec, now), false
	}
	startedAt := fence.StartedAt
	if startedAt.IsZero() {
		startedAt = now
	}
	if !rec.watermark.IsZero() && startedAt.Before(rec.watermark) {
		return t.effectiveStateLocked(rec, now), false
	}

	if fingerprint != "" {
		rec.keyFingerprint = fingerprint
	}
	rec.watermark = startedAt
	rec.lastVerifiedAt = startedAt
	rec.hasAccountSnapshot = true
	rec.needsReconcile = false
	rec.prunedPending = false

	st := &rec.state
	if label != "" {
		st.Label = label
	} else if snap.Auth.Name != "" && st.Label == "" {
		st.Label = snap.Auth.Name
	}
	if keyPrefix != "" {
		st.KeyPrefix = keyPrefix
	}
	st.Enabled = snap.Enabled
	st.BalanceUSD = snap.Credits.BalanceUSD
	st.AvailableUSD = snap.Credits.AvailableUSD
	st.HeldUSD = snap.Credits.HeldUSD
	st.InFlightDesigns = snap.Credits.InFlightDesigns
	st.EstimatedPerDesignUSD = snap.Credits.EstimatedPerDesignUSD
	if st.EstimatedPerDesignUSD <= 0 {
		st.EstimatedPerDesignUSD = 0.60
	}
	st.DesignsLeft = snap.Credits.DesignsLeft
	st.BillingExempt = snap.Credits.BillingExempt
	st.ActiveJobs = snap.ActiveJobs
	if snap.Limits.MaxActiveJobs != nil {
		st.MaxActiveJobs = *snap.Limits.MaxActiveJobs
	} else {
		st.MaxActiveJobs = 0
	}
	if !fence.CheckedAt.IsZero() && fence.CheckedAt.Before(startedAt) {
		st.LastCheckedAt = fence.CheckedAt
	} else {
		st.LastCheckedAt = startedAt
	}
	st.LastError = ""
	st.CooldownUntil = time.Time{}

	switch {
	case !snap.Enabled:
		st.State = StateDisabled
		st.CooldownUntil = now.Add(t.cfg.ExhaustedCooldown())
	case !snap.Credits.BillingExempt && snap.Credits.DesignsLeft <= 0:
		if snap.Credits.InFlightDesigns > 0 && snap.Credits.BalanceUSD >= st.EstimatedPerDesignUSD {
			st.State = StateHeld
			st.CooldownUntil = now.Add(t.cfg.HeldCooldown())
		} else {
			st.State = StateExhausted
			st.CooldownUntil = now.Add(t.cfg.ExhaustedCooldown())
		}
	case st.MaxActiveJobs > 0 && snap.ActiveJobs >= st.MaxActiveJobs:
		st.State = StateConcurrencyLimited
		st.CooldownUntil = now.Add(15 * time.Second)
	default:
		st.State = StateAvailable
		if now.Before(rec.serverCooldownUntil) {
			st.State = StateConcurrencyLimited
			st.CooldownUntil = rec.serverCooldownUntil
		}
	}

	return t.effectiveStateLocked(rec, now), true
}

// BuildAccountState classifies a GetAccount snapshot into an ephemeral
// AccountState without mutating the tracker (e.g. for disabled CPA credentials).
func BuildAccountState(authID, label, keyPrefix string, snap *AccountSnapshot, cfg Config, now time.Time) AccountState {
	st := AccountState{AuthID: authID}
	if snap == nil {
		st.State = StateUnknown
		return st
	}
	if label != "" {
		st.Label = label
	} else if snap.Auth.Name != "" {
		st.Label = snap.Auth.Name
	}
	st.KeyPrefix = keyPrefix
	st.Enabled = snap.Enabled
	st.BalanceUSD = snap.Credits.BalanceUSD
	st.AvailableUSD = snap.Credits.AvailableUSD
	st.HeldUSD = snap.Credits.HeldUSD
	st.InFlightDesigns = snap.Credits.InFlightDesigns
	st.EstimatedPerDesignUSD = snap.Credits.EstimatedPerDesignUSD
	if st.EstimatedPerDesignUSD <= 0 {
		st.EstimatedPerDesignUSD = 0.60
	}
	st.DesignsLeft = snap.Credits.DesignsLeft
	st.BillingExempt = snap.Credits.BillingExempt
	st.ActiveJobs = snap.ActiveJobs
	if snap.Limits.MaxActiveJobs != nil {
		st.MaxActiveJobs = *snap.Limits.MaxActiveJobs
	}
	st.LastCheckedAt = now
	switch {
	case !snap.Enabled:
		st.State = StateDisabled
		st.CooldownUntil = now.Add(cfg.ExhaustedCooldown())
	case !snap.Credits.BillingExempt && snap.Credits.DesignsLeft <= 0:
		if snap.Credits.InFlightDesigns > 0 && snap.Credits.BalanceUSD >= st.EstimatedPerDesignUSD {
			st.State = StateHeld
			st.CooldownUntil = now.Add(cfg.HeldCooldown())
		} else {
			st.State = StateExhausted
			st.CooldownUntil = now.Add(cfg.ExhaustedCooldown())
		}
	case st.MaxActiveJobs > 0 && snap.ActiveJobs >= st.MaxActiveJobs:
		st.State = StateConcurrencyLimited
		st.CooldownUntil = now.Add(15 * time.Second)
	default:
		st.State = StateAvailable
	}
	return st
}

// RecordAPIError mutates account state ONLY for exact unnormalized wire status+code
// pairs and advances the unified watermark when state changes.
func (t *Tracker) RecordAPIError(authID, fingerprint string, apiErr *APIError, fence WriteFence, now time.Time) {
	if apiErr == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	if fence.Epoch != 0 && fence.Epoch != t.epoch {
		return
	}
	if t.isFencedByPruneLocked(authID, fence) {
		return
	}
	rec := t.getOrCreateLocked(authID)
	if fence.CredVersion != 0 && fence.CredVersion < rec.credVersion {
		return
	}
	if fingerprint != "" && rec.keyFingerprint != "" && rec.keyFingerprint != fingerprint {
		return
	}
	startedAt := fence.StartedAt
	if startedAt.IsZero() {
		startedAt = now
	}
	// Preserve server-enforced 429 Retry-After cooldowns across concurrent mid-POST
	// quota snapshots (still fenced by epoch, pruneSeq, credVersion, and fingerprint).
	if apiErr.HTTPStatus == 429 && apiErr.WireCode == "TOO_MANY_REQUESTS" {
		secs := clampRetryAfter(apiErr.RetryAfterSeconds, 15)
		deadline := now.Add(time.Duration(secs) * time.Second)
		if deadline.After(rec.serverCooldownUntil) {
			rec.serverCooldownUntil = deadline
		}
	}
	if !rec.watermark.IsZero() && startedAt.Before(rec.watermark) {
		// If an exact 402/401/403 loses a watermark race against an overlapping
		// mid-POST quota snapshot, synchronously block admission and advance
		// watermark to now so older in-flight quota reads cannot clear needsReconcile.
		isActionable := (apiErr.HTTPStatus == 402 && apiErr.WireCode == "INSUFFICIENT_FUNDS") ||
			(apiErr.HTTPStatus == 401 && apiErr.WireCode == "UNAUTHORIZED") ||
			(apiErr.HTTPStatus == 403 && apiErr.WireCode == "PLATFORM_ACCESS_DISABLED")
		if isActionable {
			if now.After(rec.watermark) {
				rec.watermark = now
			}
			if rec.state.State != StateUnauthorized && rec.state.State != StateDisabled {
				rec.needsReconcile = true
			}
		}
		return
	}
	if fingerprint != "" {
		rec.keyFingerprint = fingerprint
	}

	st := &rec.state
	switch {
	case apiErr.HTTPStatus == 402 && apiErr.WireCode == "INSUFFICIENT_FUNDS":
		if now.After(rec.watermark) {
			rec.watermark = now
		}
		rec.lastVerifiedAt = now
		rec.needsReconcile = false
		st.LastError = apiErr.PublicMessage()
		held, bal, inFlight, est := ClassifyInsufficientFunds(apiErr.Details)
		if apiErr.Details != nil {
			if apiErr.Details.BalanceUSD != nil {
				st.BalanceUSD = bal
				st.LastCheckedAt = startedAt
			}
			if apiErr.Details.InFlightDesigns != nil {
				st.InFlightDesigns = inFlight
			}
			st.EstimatedPerDesignUSD = est
			st.HeldUSD = roundCents(float64(inFlight) * est)
		} else {
			st.HeldUSD = 0
			st.InFlightDesigns = 0
		}
		if st.EstimatedPerDesignUSD <= 0 {
			st.EstimatedPerDesignUSD = 0.60
		}
		st.DesignsLeft = 0
		st.AvailableUSD = 0
		if held {
			st.State = StateHeld
			st.CooldownUntil = now.Add(t.cfg.HeldCooldown())
		} else {
			st.State = StateExhausted
			st.CooldownUntil = now.Add(t.cfg.ExhaustedCooldown())
		}

	case apiErr.HTTPStatus == 429 && apiErr.WireCode == "TOO_MANY_REQUESTS":
		if now.After(rec.watermark) {
			rec.watermark = now
		}
		rec.lastVerifiedAt = now
		st.LastError = apiErr.PublicMessage()
		if apiErr.Details != nil {
			if apiErr.Details.ActiveJobs != nil {
				st.ActiveJobs = *apiErr.Details.ActiveJobs
			}
			if apiErr.Details.MaxActiveJobs != nil {
				st.MaxActiveJobs = *apiErr.Details.MaxActiveJobs
			}
		}
		st.State = StateConcurrencyLimited
		secs := clampRetryAfter(apiErr.RetryAfterSeconds, 15)
		deadline := now.Add(time.Duration(secs) * time.Second)
		if deadline.After(rec.serverCooldownUntil) {
			rec.serverCooldownUntil = deadline
		}
		st.CooldownUntil = rec.serverCooldownUntil

	case apiErr.HTTPStatus == 401 && apiErr.WireCode == "UNAUTHORIZED":
		if now.After(rec.watermark) {
			rec.watermark = now
		}
		rec.lastVerifiedAt = now
		rec.needsReconcile = false
		st.LastError = apiErr.PublicMessage()
		st.State = StateUnauthorized
		st.CooldownUntil = now.Add(t.cfg.ExhaustedCooldown())

	case apiErr.HTTPStatus == 403 && apiErr.WireCode == "PLATFORM_ACCESS_DISABLED":
		if now.After(rec.watermark) {
			rec.watermark = now
		}
		rec.lastVerifiedAt = now
		rec.needsReconcile = false
		st.LastError = apiErr.PublicMessage()
		st.Enabled = false
		st.State = StateDisabled
		st.CooldownUntil = now.Add(t.cfg.ExhaustedCooldown())
	}
}

func (t *Tracker) TryReserve(authID, resID string, fence WriteFence, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	if fence.Epoch != 0 && fence.Epoch != t.epoch {
		return false
	}
	if t.isFencedByPruneLocked(authID, fence) {
		return false
	}
	rec := t.getOrCreateLocked(authID)
	if fence.CredVersion == 0 || fence.CredVersion != rec.credVersion {
		return false
	}
	// Never admit work for a pruned/disabled credential awaiting reservation
	// drain, during an active server Retry-After cooldown, or while waiting for
	// a post-overlap reconciliation snapshot.
	if rec.prunedPending || now.Before(rec.serverCooldownUntil) || rec.needsReconcile {
		return false
	}
	if rec.state.State == StateUnknown || t.isExpiredCooldownLocked(rec, now) {
		if t.activeReservationsForVersionLocked(rec) > 0 {
			return false
		}
	} else {
		eff := t.effectiveStateLocked(rec, now)
		if eff.State == StateExhausted || eff.State == StateHeld || eff.State == StateConcurrencyLimited ||
			eff.State == StateDisabled || eff.State == StateUnauthorized {
			return false
		}
		if !eff.BillingExempt && eff.DesignsLeft <= 0 {
			return false
		}
		if eff.MaxActiveJobs > 0 && eff.ActiveJobs >= eff.MaxActiveJobs {
			return false
		}
	}
	if rec.reservations == nil {
		rec.reservations = make(map[string]*reservationEntry)
	}
	rec.reservations[resID] = &reservationEntry{
		epoch:       t.epoch,
		credVersion: rec.credVersion,
		startedAt:   now,
	}
	return true
}

// MarkNeedsReconcile blocks new admission on authID until a fresh RecordAccount
// started at or after now reconciles live capacity (e.g. after an ambiguous create).
func (t *Tracker) MarkNeedsReconcile(authID string, fence WriteFence, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if fence.Epoch != 0 && fence.Epoch != t.epoch {
		return
	}
	if t.isFencedByPruneLocked(authID, fence) {
		return
	}
	rec, ok := t.accounts[authID]
	if !ok {
		return
	}
	if fence.CredVersion != 0 && fence.CredVersion != rec.credVersion {
		return
	}
	if rec.state.State == StateUnauthorized || rec.state.State == StateDisabled {
		return
	}
	rec.needsReconcile = true
	if now.After(rec.watermark) {
		rec.watermark = now
	}
}

func (t *Tracker) MarkReservationAccepted(authID, resID string, fence WriteFence, acceptedAt time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if fence.Epoch != 0 && fence.Epoch != t.epoch {
		return
	}
	if rec, ok := t.accounts[authID]; ok {
		if entry, ok := rec.reservations[resID]; ok && entry.credVersion == rec.credVersion {
			entry.acceptedAt = acceptedAt
		}
	}
}

// ReleaseReservation releases a local slot. For an accepted job on the current
// credential version, it always advances rec.watermark to finishedAt (even if
// StateUnknown) and debits local estimates ONLY if no post-acceptance snapshot
// already reflected the job's credit hold (preventing double-debiting).
func (t *Tracker) ReleaseReservation(authID, resID string, fence WriteFence, finishedAt time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	rec, ok := t.accounts[authID]
	if !ok {
		return
	}
	entry, exists := rec.reservations[resID]
	if !exists {
		return
	}
	delete(rec.reservations, resID)

	if entry.epoch != t.epoch || entry.credVersion != rec.credVersion {
		return
	}
	if fence.Epoch != 0 && fence.Epoch != t.epoch {
		return
	}
	if !entry.acceptedAt.IsZero() {
		if finishedAt.After(rec.watermark) {
			rec.watermark = finishedAt
		}
		// Exact accounting across the 3 timing regimes relative to LastCheckedAt:
		// 1. LastCheckedAt < entry.startedAt (or zero): snapshot predates create -> debit locally
		//    when StateAvailable or StateConcurrencyLimited (429 supplies no balance, whereas 402
		//    already updated BalanceUSD and 401/403 are terminal).
		// 2. entry.startedAt <= LastCheckedAt < entry.acceptedAt: snapshot overlapped create
		//    (ambiguous whether Juice had already held/charged this job) -> do not double-debit,
		//    and require a fresh RecordAccount (needsReconcile=true) before admitting new work.
		// 3. LastCheckedAt >= entry.acceptedAt: snapshot postdates acceptance -> no local debit.
		if (rec.state.State == StateAvailable || rec.state.State == StateConcurrencyLimited) && !rec.state.BillingExempt {
			if rec.state.LastCheckedAt.IsZero() || rec.state.LastCheckedAt.Before(entry.startedAt) {
				cost := rec.state.EstimatedPerDesignUSD
				if cost <= 0 {
					cost = 0.60
				}
				if rec.state.DesignsLeft > 0 {
					rec.state.DesignsLeft--
				}
				rec.state.AvailableUSD = roundCents(math.Max(0, rec.state.AvailableUSD-cost))
				rec.state.BalanceUSD = roundCents(math.Max(0, rec.state.BalanceUSD-cost))
				if rec.state.DesignsLeft <= 0 && rec.state.State == StateAvailable {
					rec.state.State = StateExhausted
					rec.state.CooldownUntil = finishedAt.Add(t.cfg.ExhaustedCooldown())
				}
			} else if rec.state.LastCheckedAt.Before(entry.acceptedAt) {
				rec.needsReconcile = true
				if rec.state.State == StateAvailable {
					rec.state.State = StateHeld
					rec.state.CooldownUntil = finishedAt.Add(t.cfg.HeldCooldown())
				}
			}
		}
	}
	if rec.prunedPending && t.activeReservationsForVersionLocked(rec) == 0 {
		t.pruneSeq++
		if t.tombstones == nil {
			t.tombstones = make(map[string]uint64)
		}
		delete(t.accounts, authID)
		t.tombstones[authID] = t.pruneSeq
	}
}

// IsPendingRegistration reports whether authID is within its post-add grace
// window awaiting CPA watcher ingestion.
func (t *Tracker) IsPendingRegistration(authID string, now time.Time) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	rec, ok := t.accounts[authID]
	if !ok {
		return false
	}
	return !rec.pendingRegistrationUntil.IsZero() && now.Before(rec.pendingRegistrationUntil)
}

// ClearPendingRegistration clears the post-add registration grace once CPA has
// ingested the credential (e.g. and explicitly marked it disabled).
func (t *Tracker) ClearPendingRegistration(authID string) {
	t.ClearPendingRegistrationIfFingerprint(authID, "")
}

// ClearPendingRegistrationIfFingerprint clears the post-add registration grace
// only when fingerprint is empty or matches the currently tracked key, so a
// stale pre-watcher disabled entry cannot clear a replacement key's grace.
func (t *Tracker) ClearPendingRegistrationIfFingerprint(authID, fingerprint string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if rec, ok := t.accounts[authID]; ok {
		if fingerprint == "" || rec.keyFingerprint == "" || rec.keyFingerprint == fingerprint {
			rec.pendingRegistrationUntil = time.Time{}
		}
	}
}

// RemoveIfUnknown deletes a provisional unverified StateUnknown record when a
// pre-POST eligibility check rejects an untracked credential before any remote
// call is made, preventing phantom accounts in pool status.
func (t *Tracker) RemoveIfUnknown(authID string, fence WriteFence) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if fence.Epoch != 0 && fence.Epoch != t.epoch {
		return
	}
	rec, ok := t.accounts[authID]
	if !ok {
		return
	}
	if fence.CredVersion != 0 && fence.CredVersion != rec.credVersion {
		return
	}
	if rec.state.State == StateUnknown && rec.lastVerifiedAt.IsZero() && t.activeReservationsForVersionLocked(rec) == 0 {
		delete(t.accounts, authID)
	}
}

func (t *Tracker) MarkUnknown(authID string, fence WriteFence) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if fence.Epoch != 0 && fence.Epoch != t.epoch {
		return
	}
	if t.isFencedByPruneLocked(authID, fence) {
		return
	}
	rec, ok := t.accounts[authID]
	if !ok {
		return
	}
	if fence.CredVersion != 0 && fence.CredVersion < rec.credVersion {
		return
	}
	if !fence.StartedAt.IsZero() && !rec.watermark.IsZero() && fence.StartedAt.Before(rec.watermark) {
		return
	}
	if !fence.StartedAt.IsZero() && fence.StartedAt.After(rec.watermark) {
		rec.watermark = fence.StartedAt
	}
	rec.state = AccountState{
		AuthID: authID,
		Label:  rec.state.Label,
		State:  StateUnknown,
	}
}

func (t *Tracker) ShouldRefresh(authID string, now time.Time) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()

	rec, ok := t.accounts[authID]
	if !ok || rec.needsReconcile || rec.state.LastCheckedAt.IsZero() {
		return true
	}
	return now.Sub(rec.state.LastCheckedAt) >= t.cfg.QuotaCacheTTL()
}

func (t *Tracker) Get(authID string, now time.Time) (AccountState, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	rec, ok := t.accounts[authID]
	if !ok {
		return AccountState{}, false
	}
	return t.effectiveStateLocked(rec, now), true
}

// MarkPendingRegistration sets a short grace window so background reconciliation
// does not prune a freshly saved auth file before CPA's file watcher ingests it.
func (t *Tracker) MarkPendingRegistration(authID string, until time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if rec, ok := t.accounts[authID]; ok {
		rec.pendingRegistrationUntil = until
	}
}

// Prune removes deleted accounts without bumping the global epoch (preserving
// in-flight reservations on all surviving wallets), records prune tombstones so
// delayed pre-prune writes cannot resurrect deleted credentials, protects
// freshly saved accounts awaiting CPA watcher registration, and rejects stale
// inventory listings when a newer listing or account save has occurred.
func (t *Tracker) Prune(knownIDs map[string]struct{}, expectedInventoryVersion, expectedListSeq uint64, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.savesInFlight > 0 {
		return
	}
	if expectedInventoryVersion != 0 && expectedInventoryVersion != t.inventoryVersion {
		return
	}
	if expectedListSeq != 0 && expectedListSeq != t.lastListSeq {
		return
	}
	var deleted []string
	var pendingPrune []*accountRecord
	for id, rec := range t.accounts {
		if _, ok := knownIDs[id]; ok {
			rec.pendingRegistrationUntil = time.Time{}
			rec.prunedPending = false
			continue
		}
		if !rec.pendingRegistrationUntil.IsZero() && now.Before(rec.pendingRegistrationUntil) {
			continue
		}
		// Never prune (or mark prunedPending) an account that received a newer
		// verified observation after this inventory listing started.
		if !rec.lastVerifiedAt.IsZero() && rec.lastVerifiedAt.After(now) {
			continue
		}
		if t.activeReservationsForVersionLocked(rec) > 0 {
			pendingPrune = append(pendingPrune, rec)
			continue
		}
		deleted = append(deleted, id)
	}
	if len(deleted) > 0 || len(pendingPrune) > 0 {
		t.pruneSeq++
		for _, rec := range pendingPrune {
			rec.prunedPending = true
			// Advance bornAtPruneSeq so pre-prune writes stay fenced even if the
			// wallet is later re-enabled before its reservation drains.
			rec.bornAtPruneSeq = t.pruneSeq
		}
		if len(deleted) > 0 {
			if t.tombstones == nil {
				t.tombstones = make(map[string]uint64)
			}
			for _, id := range deleted {
				delete(t.accounts, id)
				t.tombstones[id] = t.pruneSeq
			}
		}
	}
}

func (t *Tracker) isExpiredCooldownLocked(rec *accountRecord, now time.Time) bool {
	if rec.needsReconcile || now.Before(rec.serverCooldownUntil) {
		return false
	}
	st := rec.state
	if st.State != StateHeld && st.State != StateConcurrencyLimited && st.State != StateExhausted {
		return false
	}
	deadline := st.CooldownUntil
	if rec.serverCooldownUntil.After(deadline) {
		deadline = rec.serverCooldownUntil
	}
	return !deadline.IsZero() && !now.Before(deadline)
}

func (t *Tracker) activeReservationsForVersionLocked(rec *accountRecord) int {
	n := 0
	for _, entry := range rec.reservations {
		if entry.epoch == t.epoch && entry.credVersion == rec.credVersion {
			n++
		}
	}
	return n
}

func (t *Tracker) PickCandidate(candidates []Candidate, mixedProviders bool, now time.Time) PickResult {
	if len(candidates) == 0 {
		return PickResult{Handled: false}
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	type tierGroup struct {
		priority int
		ready    []AccountState
		unknown  []Candidate
	}
	tiers := make(map[int]*tierGroup)
	var unavailableIDs []string
	exhaustedCount := 0
	heldCount := 0
	concurrencyCount := 0
	minRetrySecs := 0

	getTier := func(p int) *tierGroup {
		g, ok := tiers[p]
		if !ok {
			g = &tierGroup{priority: p}
			tiers[p] = g
		}
		return g
	}
	updateMinRetry := func(until time.Time) {
		secs := int(math.Ceil(until.Sub(now).Seconds()))
		if secs < 5 {
			secs = 5
		}
		if minRetrySecs == 0 || secs < minRetrySecs {
			minRetrySecs = secs
		}
	}

	for _, cand := range candidates {
		rec, ok := t.accounts[cand.AuthID]
		if ok && (rec.prunedPending || rec.state.State == StateUnauthorized || rec.state.State == StateDisabled) {
			unavailableIDs = append(unavailableIDs, cand.AuthID)
			continue
		}
		if ok && now.Before(rec.serverCooldownUntil) {
			concurrencyCount++
			unavailableIDs = append(unavailableIDs, cand.AuthID)
			updateMinRetry(rec.serverCooldownUntil)
			continue
		}
		if ok && rec.needsReconcile {
			heldCount++
			unavailableIDs = append(unavailableIDs, cand.AuthID)
			updateMinRetry(now.Add(5 * time.Second))
			continue
		}
		if !ok || rec.state.State == StateUnknown {
			if ok && t.activeReservationsForVersionLocked(rec) > 0 {
				heldCount++
				unavailableIDs = append(unavailableIDs, cand.AuthID)
				continue
			}
			getTier(cand.Priority).unknown = append(getTier(cand.Priority).unknown, cand)
			continue
		}
		if t.isExpiredCooldownLocked(rec, now) {
			if t.activeReservationsForVersionLocked(rec) > 0 {
				heldCount++
				unavailableIDs = append(unavailableIDs, cand.AuthID)
				continue
			}
			getTier(cand.Priority).unknown = append(getTier(cand.Priority).unknown, cand)
			continue
		}

		eff := t.effectiveStateLocked(rec, now)
		switch eff.State {
		case StateAvailable:
			getTier(cand.Priority).ready = append(getTier(cand.Priority).ready, eff)
		case StateExhausted:
			exhaustedCount++
			unavailableIDs = append(unavailableIDs, cand.AuthID)
		case StateHeld:
			heldCount++
			unavailableIDs = append(unavailableIDs, cand.AuthID)
			updateMinRetry(eff.CooldownUntil)
		case StateConcurrencyLimited:
			concurrencyCount++
			unavailableIDs = append(unavailableIDs, cand.AuthID)
			updateMinRetry(eff.CooldownUntil)
		default:
			unavailableIDs = append(unavailableIDs, cand.AuthID)
		}
	}

	if mixedProviders {
		return PickResult{
			Handled:           false,
			ExcludeCandidates: unavailableIDs,
		}
	}

	priorities := make([]int, 0, len(tiers))
	for p := range tiers {
		priorities = append(priorities, p)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(priorities)))

	for _, p := range priorities {
		g := tiers[p]
		if len(g.ready) > 0 {
			chosen := t.selectReadyLocked(g.ready)
			return PickResult{AuthID: chosen.AuthID, Handled: true}
		}
		if len(g.unknown) > 0 {
			sort.Slice(g.unknown, func(i, j int) bool { return g.unknown[i].AuthID < g.unknown[j].AuthID })
			idx := int(t.rrCursor % uint64(len(g.unknown)))
			t.rrCursor++
			return PickResult{AuthID: g.unknown[idx].AuthID, Handled: true}
		}
	}

	if heldCount > 0 || concurrencyCount > 0 {
		if minRetrySecs <= 0 {
			minRetrySecs = t.cfg.HeldCooldownSeconds
		}
		return PickResult{
			Handled:           true,
			Reject:            true,
			RejectCode:        "juice_pool_busy",
			RejectReason:      "all funded Juice accounts are currently busy or holding in-flight credits; retry shortly",
			HTTPStatus:        429,
			RetryAfterSeconds: minRetrySecs,
		}
	}
	if exhaustedCount > 0 {
		return PickResult{
			Handled:      true,
			Reject:       true,
			RejectCode:   "juice_pool_exhausted",
			RejectReason: "all Juice accounts are exhausted (0 designs left)",
			HTTPStatus:   503,
		}
	}
	return PickResult{
		Handled:      true,
		Reject:       true,
		RejectCode:   "auth_unavailable",
		RejectReason: "all Juice accounts are currently unavailable",
		HTTPStatus:   503,
	}
}

func (t *Tracker) effectiveStateLocked(rec *accountRecord, now time.Time) AccountState {
	eff := rec.state
	definitelyUncounted := 0
	possiblyCounted := 0
	activeCount := 0
	for _, entry := range rec.reservations {
		if entry.epoch != t.epoch || entry.credVersion != rec.credVersion {
			continue
		}
		activeCount++
		if entry.acceptedAt.IsZero() || rec.state.LastCheckedAt.IsZero() || rec.state.LastCheckedAt.Before(entry.acceptedAt) {
			definitelyUncounted++
		} else {
			possiblyCounted++
		}
	}
	eff.LocalReservations = activeCount

	if !eff.CooldownUntil.IsZero() && !now.Before(eff.CooldownUntil) {
		eff.CooldownUntil = time.Time{}
	}
	if now.Before(rec.serverCooldownUntil) && (eff.CooldownUntil.IsZero() || rec.serverCooldownUntil.After(eff.CooldownUntil)) {
		eff.CooldownUntil = rec.serverCooldownUntil
		if eff.State == StateAvailable {
			eff.State = StateConcurrencyLimited
		}
	}
	if rec.needsReconcile && eff.State == StateAvailable {
		eff.State = StateHeld
	}

	// At most rec.state.ActiveJobs / InFlightDesigns of possiblyCounted can
	// already be reflected in the snapshot; any excess must still be counted
	// locally so a partial snapshot can never reopen a reserved slot.
	uncountedJobs := definitelyUncounted
	if possiblyCounted > eff.ActiveJobs {
		uncountedJobs += possiblyCounted - eff.ActiveJobs
	}
	uncountedDesigns := definitelyUncounted
	if possiblyCounted > eff.InFlightDesigns {
		uncountedDesigns += possiblyCounted - eff.InFlightDesigns
	}

	if eff.State != StateUnknown && (uncountedJobs > 0 || uncountedDesigns > 0) {
		cost := eff.EstimatedPerDesignUSD
		if cost <= 0 {
			cost = 0.60
		}
		eff.ActiveJobs += uncountedJobs
		eff.InFlightDesigns += uncountedDesigns
		if !eff.BillingExempt && uncountedDesigns > 0 {
			eff.HeldUSD = roundCents(eff.HeldUSD + float64(uncountedDesigns)*cost)
			eff.AvailableUSD = roundCents(math.Max(0, eff.AvailableUSD-float64(uncountedDesigns)*cost))
			if eff.DesignsLeft > uncountedDesigns {
				eff.DesignsLeft -= uncountedDesigns
			} else {
				eff.DesignsLeft = 0
			}
			if eff.State == StateAvailable && eff.DesignsLeft <= 0 {
				eff.State = StateHeld
				eff.CooldownUntil = now.Add(t.cfg.HeldCooldown())
			}
		}
		if eff.State == StateAvailable && eff.MaxActiveJobs > 0 && eff.ActiveJobs >= eff.MaxActiveJobs {
			eff.State = StateConcurrencyLimited
			eff.CooldownUntil = now.Add(15 * time.Second)
		}
	}
	return eff
}

func (t *Tracker) selectReadyLocked(ready []AccountState) AccountState {
	switch t.cfg.RoutingStrategy {
	case "highest_balance":
		sort.Slice(ready, func(i, j int) bool {
			if ready[i].BillingExempt != ready[j].BillingExempt {
				return ready[i].BillingExempt
			}
			if ready[i].AvailableUSD != ready[j].AvailableUSD {
				return ready[i].AvailableUSD > ready[j].AvailableUSD
			}
			if ready[i].DesignsLeft != ready[j].DesignsLeft {
				return ready[i].DesignsLeft > ready[j].DesignsLeft
			}
			if ready[i].ActiveJobs != ready[j].ActiveJobs {
				return ready[i].ActiveJobs < ready[j].ActiveJobs
			}
			return ready[i].AuthID < ready[j].AuthID
		})
		return ready[0]
	case "round_robin":
		sort.Slice(ready, func(i, j int) bool { return ready[i].AuthID < ready[j].AuthID })
		idx := int(t.rrCursor % uint64(len(ready)))
		t.rrCursor++
		return ready[idx]
	default: // drain_lowest
		sort.Slice(ready, func(i, j int) bool {
			if ready[i].BillingExempt != ready[j].BillingExempt {
				return !ready[i].BillingExempt
			}
			if ready[i].AvailableUSD != ready[j].AvailableUSD {
				return ready[i].AvailableUSD < ready[j].AvailableUSD
			}
			if ready[i].DesignsLeft != ready[j].DesignsLeft {
				return ready[i].DesignsLeft < ready[j].DesignsLeft
			}
			if ready[i].ActiveJobs != ready[j].ActiveJobs {
				return ready[i].ActiveJobs < ready[j].ActiveJobs
			}
			return ready[i].AuthID < ready[j].AuthID
		})
		return ready[0]
	}
}

func (t *Tracker) Summary(now time.Time) PoolSummary {
	t.mu.RLock()
	defer t.mu.RUnlock()

	summary := PoolSummary{
		RoutingStrategy: t.cfg.RoutingStrategy,
		ConfigError:     t.configError,
		Accounts:        make([]AccountState, 0, len(t.accounts)),
	}
	for _, rec := range t.accounts {
		if rec.prunedPending {
			continue
		}
		cp := t.effectiveStateLocked(rec, now)
		summary.Accounts = append(summary.Accounts, cp)
		if cp.State != StateDisabled && cp.State != StateUnauthorized && cp.State != StateUnknown {
			summary.TotalBalanceUSD = roundCents(summary.TotalBalanceUSD + cp.BalanceUSD)
			summary.TotalAvailableUSD = roundCents(summary.TotalAvailableUSD + cp.AvailableUSD)
			summary.TotalHeldUSD = roundCents(summary.TotalHeldUSD + cp.HeldUSD)
			summary.TotalDesignsLeft += cp.DesignsLeft
			summary.TotalActiveJobs += cp.ActiveJobs
		}
		switch cp.State {
		case StateAvailable:
			summary.AvailableAccounts++
		case StateHeld:
			summary.HeldAccounts++
		case StateExhausted:
			summary.ExhaustedAccounts++
		}
	}
	summary.TotalAccounts = len(summary.Accounts)
	sort.Slice(summary.Accounts, func(i, j int) bool {
		return summary.Accounts[i].AuthID < summary.Accounts[j].AuthID
	})
	return summary
}

func (t *Tracker) isFencedByPruneLocked(authID string, fence WriteFence) bool {
	if rec, ok := t.accounts[authID]; ok {
		return fence.PruneSeq < rec.bornAtPruneSeq
	}
	if tombSeq, ok := t.tombstones[authID]; ok {
		return fence.PruneSeq < tombSeq
	}
	return false
}

func (t *Tracker) getOrCreateLocked(authID string) *accountRecord {
	return t.getOrCreateWithBumpLocked(authID, true)
}

func (t *Tracker) getOrCreateWithBumpLocked(authID string, bumpInventory bool) *accountRecord {
	rec, ok := t.accounts[authID]
	if !ok {
		rec = &accountRecord{
			state: AccountState{
				AuthID: authID,
				State:  StateUnknown,
			},
			credVersion:    1,
			bornAtPruneSeq: t.pruneSeq,
		}
		t.accounts[authID] = rec
		delete(t.tombstones, authID)
		if bumpInventory {
			t.inventoryVersion++
		}
	}
	return rec
}

func roundCents(v float64) float64 {
	return math.Round(v*100) / 100
}
