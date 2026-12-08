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
	startedAt  time.Time
	acceptedAt time.Time // zero while POST /v1/generations is still pending
}

type accountRecord struct {
	state               AccountState
	keyFingerprint      string
	credVersion         uint64
	serverCooldownUntil time.Time
	reservations        map[string]*reservationEntry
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

// WriteFence fences async upstream responses against config/upstream changes,
// in-place credential rotations, and out-of-order request completion.
type WriteFence struct {
	Epoch       uint64
	CredVersion uint64
	StartedAt   time.Time
}

type Tracker struct {
	mu               sync.RWMutex
	cfg              Config
	accounts         map[string]*accountRecord
	epoch            uint64
	inventoryVersion uint64
	rrCursor         uint64
	configError      string
}

func NewTracker(cfg Config) *Tracker {
	return &Tracker{
		cfg:              cfg,
		accounts:         make(map[string]*accountRecord),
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
		t.epoch++
	}
	t.cfg = cfg
}

func (t *Tracker) SetConfigError(configErr string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.configError = configErr
}

func (t *Tracker) InventoryVersion() uint64 {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.inventoryVersion
}

func (t *Tracker) BumpInventoryVersion() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.inventoryVersion++
}

// BeginObservation atomically synchronizes the credential fingerprint (bumping
// credVersion on rotation and clearing stale state) and captures (Config, WriteFence)
// together before network I/O begins.
func (t *Tracker) BeginObservation(authID, fingerprint string, now time.Time) (Config, WriteFence) {
	t.mu.Lock()
	defer t.mu.Unlock()
	rec := t.getOrCreateLocked(authID)
	if fingerprint != "" && rec.keyFingerprint != "" && rec.keyFingerprint != fingerprint {
		rec.credVersion++
		rec.keyFingerprint = fingerprint
		rec.serverCooldownUntil = time.Time{}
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
		StartedAt:   now,
	}
}

func (t *Tracker) RecordAccount(authID, label, keyPrefix, fingerprint string, snap AccountSnapshot, fence WriteFence, now time.Time) AccountState {
	t.mu.Lock()
	defer t.mu.Unlock()

	if fence.Epoch != 0 && fence.Epoch != t.epoch {
		return AccountState{AuthID: authID, State: StateUnknown}
	}

	rec := t.getOrCreateLocked(authID)
	if fence.CredVersion != 0 && fence.CredVersion < rec.credVersion {
		return t.effectiveStateLocked(rec, now)
	}
	if fingerprint != "" && rec.keyFingerprint != "" && rec.keyFingerprint != fingerprint {
		return t.effectiveStateLocked(rec, now)
	}
	startedAt := fence.StartedAt
	if startedAt.IsZero() {
		startedAt = now
	}
	if !rec.state.LastCheckedAt.IsZero() && startedAt.Before(rec.state.LastCheckedAt) {
		return t.effectiveStateLocked(rec, now)
	}

	if fingerprint != "" {
		rec.keyFingerprint = fingerprint
	}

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
	st.LastCheckedAt = startedAt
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

	return t.effectiveStateLocked(rec, now)
}

func (t *Tracker) RecordAPIError(authID, fingerprint string, apiErr *APIError, fence WriteFence, now time.Time) {
	if apiErr == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	if fence.Epoch != 0 && fence.Epoch != t.epoch {
		return
	}
	rec := t.getOrCreateLocked(authID)
	if fence.CredVersion != 0 && fence.CredVersion < rec.credVersion {
		return
	}
	if fingerprint != "" && rec.keyFingerprint != "" && rec.keyFingerprint != fingerprint {
		return
	}
	// Ignore stale errors from requests started before a newer snapshot was recorded.
	if !fence.StartedAt.IsZero() && !rec.state.LastCheckedAt.IsZero() && fence.StartedAt.Before(rec.state.LastCheckedAt) {
		return
	}
	if fingerprint != "" {
		rec.keyFingerprint = fingerprint
	}

	st := &rec.state
	st.LastError = apiErr.PublicMessage()

	switch apiErr.HTTPStatus {
	case 402:
		held, bal, inFlight, est := ClassifyInsufficientFunds(apiErr.Details)
		if apiErr.Details != nil {
			if apiErr.Details.BalanceUSD != nil {
				st.BalanceUSD = bal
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
	case 429:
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
	case 401:
		st.State = StateUnauthorized
		st.CooldownUntil = now.Add(t.cfg.ExhaustedCooldown())
	case 403:
		if apiErr.Code == "PLATFORM_ACCESS_DISABLED" {
			st.Enabled = false
			st.State = StateDisabled
			st.CooldownUntil = now.Add(t.cfg.ExhaustedCooldown())
		}
	}
}

// TryReserve atomically verifies capacity and reserves one execution slot before
// POST /v1/generations. Unknown and cooldown-expired accounts allow at most 1
// concurrent probe at a time.
func (t *Tracker) TryReserve(authID, resID string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	rec := t.getOrCreateLocked(authID)
	if rec.state.State == StateUnknown || t.isExpiredCooldownLocked(rec, now) {
		// Limit unknown / cooldown-expired accounts to 1 active probe at a time.
		if len(rec.reservations) > 0 {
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
	rec.reservations[resID] = &reservationEntry{startedAt: now}
	return true
}

// MarkReservationAccepted records when POST /v1/generations was accepted by Juice
// so snapshots taken before acceptance never drop the reservation prematurely.
func (t *Tracker) MarkReservationAccepted(authID, resID string, acceptedAt time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if rec, ok := t.accounts[authID]; ok {
		if entry, ok := rec.reservations[resID]; ok {
			entry.acceptedAt = acceptedAt
		}
	}
}

// ReleaseReservation releases a local execution slot. If a billable job was
// accepted and no snapshot started AFTER job completion has arrived yet, it
// decrements known DesignsLeft by 1 so releasing never restores stale capacity.
func (t *Tracker) ReleaseReservation(authID, resID string, finishedAt time.Time) {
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

	if !entry.acceptedAt.IsZero() && rec.state.State != StateUnknown && !rec.state.BillingExempt &&
		(rec.state.LastCheckedAt.IsZero() || !rec.state.LastCheckedAt.After(finishedAt)) {
		cost := rec.state.EstimatedPerDesignUSD
		if cost <= 0 {
			cost = 0.60
		}
		if rec.state.DesignsLeft > 0 {
			rec.state.DesignsLeft--
		}
		rec.state.AvailableUSD = roundCents(math.Max(0, rec.state.AvailableUSD-cost))
		rec.state.BalanceUSD = roundCents(math.Max(0, rec.state.BalanceUSD-cost))
		if rec.state.DesignsLeft <= 0 {
			rec.state.State = StateExhausted
			rec.state.CooldownUntil = finishedAt.Add(t.cfg.ExhaustedCooldown())
		}
	}
}

func (t *Tracker) MarkUnknown(authID string, fence WriteFence) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if fence.Epoch != 0 && fence.Epoch != t.epoch {
		return
	}
	rec, ok := t.accounts[authID]
	if !ok {
		return
	}
	if fence.CredVersion != 0 && fence.CredVersion < rec.credVersion {
		return
	}
	if !fence.StartedAt.IsZero() && !rec.state.LastCheckedAt.IsZero() && fence.StartedAt.Before(rec.state.LastCheckedAt) {
		return
	}
	rec.state = AccountState{
		AuthID: authID,
		Label:  rec.state.Label,
		State:  StateUnknown,
	}
	rec.serverCooldownUntil = time.Time{}
}

func (t *Tracker) ShouldRefresh(authID string, now time.Time) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()

	rec, ok := t.accounts[authID]
	if !ok || rec.state.LastCheckedAt.IsZero() {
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

// Prune removes accounts absent from knownIDs only if inventoryVersion has not
// changed since the inventory was listed (preventing stale refreshes from pruning
// newly added accounts).
func (t *Tracker) Prune(knownIDs map[string]struct{}, expectedInventoryVersion uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if expectedInventoryVersion != 0 && expectedInventoryVersion != t.inventoryVersion {
		return
	}
	changed := false
	for id := range t.accounts {
		if _, ok := knownIDs[id]; !ok {
			delete(t.accounts, id)
			changed = true
		}
	}
	if changed {
		t.epoch++
	}
}

func (t *Tracker) isExpiredCooldownLocked(rec *accountRecord, now time.Time) bool {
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
		if !ok || rec.state.State == StateUnknown {
			if ok && len(rec.reservations) > 0 {
				heldCount++
				unavailableIDs = append(unavailableIDs, cand.AuthID)
				continue
			}
			getTier(cand.Priority).unknown = append(getTier(cand.Priority).unknown, cand)
			continue
		}
		if t.isExpiredCooldownLocked(rec, now) {
			if len(rec.reservations) > 0 {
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
	// Count every pending-create reservation (acceptedAt.IsZero()) plus any accepted
	// reservation whose POST was accepted at or after the last upstream snapshot started.
	uncounted := 0
	for _, entry := range rec.reservations {
		if entry.acceptedAt.IsZero() || rec.state.LastCheckedAt.IsZero() || !entry.acceptedAt.Before(rec.state.LastCheckedAt) {
			uncounted++
		}
	}
	eff.LocalReservations = len(rec.reservations)

	if !eff.CooldownUntil.IsZero() && !now.Before(eff.CooldownUntil) {
		eff.CooldownUntil = time.Time{}
	}
	if now.Before(rec.serverCooldownUntil) && (eff.CooldownUntil.IsZero() || rec.serverCooldownUntil.After(eff.CooldownUntil)) {
		eff.CooldownUntil = rec.serverCooldownUntil
		if eff.State == StateAvailable {
			eff.State = StateConcurrencyLimited
		}
	}

	if uncounted > 0 && eff.State != StateUnknown {
		cost := eff.EstimatedPerDesignUSD
		if cost <= 0 {
			cost = 0.60
		}
		eff.ActiveJobs += uncounted
		eff.InFlightDesigns += uncounted
		if !eff.BillingExempt {
			eff.HeldUSD = roundCents(eff.HeldUSD + float64(uncounted)*cost)
			eff.AvailableUSD = roundCents(math.Max(0, eff.AvailableUSD-float64(uncounted)*cost))
			if eff.DesignsLeft > uncounted {
				eff.DesignsLeft -= uncounted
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
		TotalAccounts:   len(t.accounts),
		Accounts:        make([]AccountState, 0, len(t.accounts)),
	}
	for _, rec := range t.accounts {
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
	sort.Slice(summary.Accounts, func(i, j int) bool {
		return summary.Accounts[i].AuthID < summary.Accounts[j].AuthID
	})
	return summary
}

func (t *Tracker) getOrCreateLocked(authID string) *accountRecord {
	rec, ok := t.accounts[authID]
	if !ok {
		rec = &accountRecord{
			state: AccountState{
				AuthID: authID,
				State:  StateUnknown,
			},
			credVersion: 1,
		}
		t.accounts[authID] = rec
	}
	return rec
}

func roundCents(v float64) float64 {
	return math.Round(v*100) / 100
}
