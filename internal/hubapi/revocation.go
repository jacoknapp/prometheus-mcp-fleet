// Copyright The prometheus-mcp-fleet Authors.
// SPDX-License-Identifier: Apache-2.0

package hubapi

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"time"
)

// DefaultRevocationInterval is how often a [RevocationEnforcer] re-checks its
// live sessions when [RevocationEnforcerOptions.Interval] is zero.
//
// It is short because the thing it bounds is how long a compromised spoke
// keeps answering queries after an operator revoked its certificate on a
// different replica, and long enough that the check is free: one pass compares
// a handful of serials against an in-memory set, and only refreshes the set
// from the shared state when the revocation epoch has moved.
const DefaultRevocationInterval = 15 * time.Second

// RevocationEnforcerOptions configures [NewRevocationEnforcer]. Sessions and
// Lookup are required; every other field has a documented default.
type RevocationEnforcerOptions struct {
	// Sessions is the hub's live spoke sessions. Required.
	Sessions SessionCloser
	// Lookup reports the current cached revocation for an admitting serial.
	// Required. Use the same cache as the tunnel handshake.
	Lookup func(serial string) (RevokedCert, bool)
	// Refresh, when set, reloads the cache at the top of each timed sweep.
	// It keeps revocation state and its staleness gauge up to date on idle
	// replicas as well. Refresh errors leave the last known revocations in
	// effect.
	Refresh func(ctx context.Context)
	// Interval is how often live sessions are checked. Zero means
	// [DefaultRevocationInterval]; it must not be negative.
	Interval time.Duration
	// Logger receives the security event. Nil discards it.
	Logger *slog.Logger
	// Metrics counts the security event. Nil means [NopMetrics].
	Metrics Metrics
}

// RevocationEnforcer removes revoked spoke sessions on every replica. A
// superseded certificate drains admitted calls while an operator revocation
// closes its transport immediately, including any earlier drain.
type RevocationEnforcer struct {
	sessions SessionCloser
	lookup   func(serial string) (RevokedCert, bool)
	refresh  func(ctx context.Context)
	interval time.Duration
	log      *slog.Logger
	metrics  Metrics
}

// NewRevocationEnforcer validates opts and returns the enforcer. Nothing runs
// until [RevocationEnforcer.Run] or [RevocationEnforcer.Enforce] is called.
func NewRevocationEnforcer(opts RevocationEnforcerOptions) (*RevocationEnforcer, error) {
	switch {
	case opts.Sessions == nil:
		return nil, errors.New("hubapi: RevocationEnforcerOptions.Sessions is required")
	case opts.Lookup == nil:
		return nil, errors.New("hubapi: RevocationEnforcerOptions.Lookup is required")
	case opts.Interval < 0:
		return nil, errors.New("hubapi: RevocationEnforcerOptions.Interval is negative")
	}
	e := &RevocationEnforcer{
		sessions: opts.Sessions,
		lookup:   opts.Lookup,
		refresh:  opts.Refresh,
		interval: opts.Interval,
		log:      opts.Logger,
		metrics:  opts.Metrics,
	}
	if e.interval == 0 {
		e.interval = DefaultRevocationInterval
	}
	if e.log == nil {
		e.log = slog.New(slog.DiscardHandler)
	}
	if e.metrics == nil {
		e.metrics = NopMetrics{}
	}
	return e, nil
}

// Run enforces revocations on a timer until ctx is cancelled. It is meant to
// be one member of the hub's run group and returns nothing: there is no
// failure mode that should take the process down, because the predicate
// already decides what to do about a store it cannot reach.
func (e *RevocationEnforcer) Run(ctx context.Context) {
	t := time.NewTicker(e.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if e.refresh != nil {
				e.refresh(ctx)
			}
			e.Enforce(ctx)
		}
	}
}

// Enforce runs one pass and returns the cluster IDs of affected sessions,
// sorted, including duplicates when a cluster has several sessions.
func (e *RevocationEnforcer) Enforce(ctx context.Context) []string {
	retired := e.sessions.RetireSupersededBy(func(serial string) bool {
		revocation, ok := e.lookup(serial)
		return ok && revocation.Superseded
	})
	closed := e.sessions.CloseRevokedBy(func(serial string) bool {
		revocation, ok := e.lookup(serial)
		return ok && !revocation.Superseded
	})
	e.audit(ctx, retired, true)
	e.audit(ctx, closed, false)

	affected := slices.Concat(retired, closed)
	slices.Sort(affected)
	return affected
}

func (e *RevocationEnforcer) audit(ctx context.Context, affected []string, superseded bool) {
	if len(affected) == 0 {
		return
	}
	securityEvent(ctx, e.log, e.metrics, sessionEvent(superseded), systemActor, "",
		slog.Int("sessions", len(affected)),
		slog.String("clusters", strings.Join(uniqueSorted(affected), ",")))
}

func sessionEvent(superseded bool) string {
	if superseded {
		return EventSessionRetired
	}
	return EventSessionRevoked
}

// uniqueSorted returns the distinct values of ids, sorted. The input is one
// entry per closed session; this is the set of clusters those sessions were
// serving, which is what an audit line names.
func uniqueSorted(ids []string) []string {
	out := slices.Clone(ids)
	slices.Sort(out)
	return slices.Compact(out)
}
