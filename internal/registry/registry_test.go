// Copyright The prometheus-mcp-fleet Authors.
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/jacoknapp/prometheus-mcp-fleet/internal/fleet"
	"github.com/jacoknapp/prometheus-mcp-fleet/internal/tunnel"
)

// waitFor polls cond until it holds or the test's patience runs out. It exists
// so the facts-poller assertions do not race the poller goroutine; sleeping a
// fixed interval instead would be either flaky or slow.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// entryCount reports the size of the internal map, which is what distinguishes
// "filtered from every read path" from "actually evicted".
func entryCount(r *Registry) int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.entries)
}

// poolSize reports how many live slots cluster id's entry currently holds. 0
// for a cluster with no entry at all.
func poolSize(r *Registry, id string) int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.entries[id]
	if !ok {
		return 0
	}
	return len(e.slots)
}

// onlySlot returns the one slot in cluster id's pool, failing the test if
// there is not exactly one. Most of the pre-pooling tests attach a single
// fakeSession per cluster, which (via its deterministic CertSerial) always
// lands in one slot, so this lets them keep asserting on internal session
// state without caring about the pool machinery.
func onlySlot(t *testing.T, r *Registry, id string) *slot {
	t.Helper()
	_, sl := soleSlot(t, r, id)
	return sl
}

// soleSlot is like onlySlot but also returns the slot's key, for a test that
// needs to call an id/key-addressed method such as [Registry.applyFacts]
// directly.
func soleSlot(t *testing.T, r *Registry, id string) (string, *slot) {
	t.Helper()
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.entries[id]
	if !ok {
		t.Fatalf("no entry for cluster %s", id)
	}
	if len(e.slots) != 1 {
		t.Fatalf("cluster %s has %d slots, want exactly 1", id, len(e.slots))
	}
	for k, sl := range e.slots {
		return k, sl
	}
	panic("unreachable")
}

func TestNewDefaultsAndValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		opts    Options
		wantErr bool
		check   func(t *testing.T, r *Registry)
	}{
		{
			name: "zero value is usable",
			opts: Options{},
			check: func(t *testing.T, r *Registry) {
				if r.pollInterval != DefaultFactsPollInterval {
					t.Errorf("pollInterval = %s, want %s", r.pollInterval, DefaultFactsPollInterval)
				}
				if r.pollTimeout != DefaultFactsPollTimeout {
					t.Errorf("pollTimeout = %s, want %s", r.pollTimeout, DefaultFactsPollTimeout)
				}
				if r.grace != DefaultDisconnectGrace {
					t.Errorf("grace = %s, want %s", r.grace, DefaultDisconnectGrace)
				}
				if r.sweepInterval != time.Minute {
					t.Errorf("sweepInterval = %s, want 1m", r.sweepInterval)
				}
				if r.log == nil || r.metrics == nil || r.now == nil {
					t.Error("New left a nil logger, metrics or clock")
				}
			},
		},
		{
			name: "negative grace disables the window",
			opts: Options{DisconnectGrace: -1},
			check: func(t *testing.T, r *Registry) {
				if r.grace != 0 {
					t.Errorf("grace = %s, want 0", r.grace)
				}
				if r.sweepInterval != time.Second {
					t.Errorf("sweepInterval = %s, want 1s", r.sweepInterval)
				}
			},
		},
		{
			// The two cases above both land in a clamped region: a 5m grace
			// derives 75s and is pulled down to the 1m ceiling, and a zero
			// grace derives 0 and is pushed up to the 1s floor. In neither
			// does the quarter actually decide the answer. A grace between
			// 4s and 4m is the only band where it does, so it is the only
			// band that tests the derivation rather than the clamps.
			name: "a grace between the clamps sweeps at a quarter of it",
			opts: Options{DisconnectGrace: 40 * time.Second},
			check: func(t *testing.T, r *Registry) {
				if r.sweepInterval != 10*time.Second {
					t.Errorf("sweepInterval = %s, want 10s (a quarter of the 40s grace)", r.sweepInterval)
				}
			},
		},
		{
			name: "explicit sweep interval is honoured",
			opts: Options{SweepInterval: 3 * time.Second},
			check: func(t *testing.T, r *Registry) {
				if r.sweepInterval != 3*time.Second {
					t.Errorf("sweepInterval = %s, want 3s", r.sweepInterval)
				}
			},
		},
		{name: "negative poll interval", opts: Options{FactsPollInterval: -1}, wantErr: true},
		{name: "negative poll timeout", opts: Options{FactsPollTimeout: -1}, wantErr: true},
		{name: "negative sweep interval", opts: Options{SweepInterval: -1}, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, err := New(tc.opts)
			if tc.wantErr {
				if err == nil {
					t.Fatal("New: want error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			tc.check(t, r)
		})
	}
}

// TestOnSessionDescribesBeforeDeciding pins the ordering the security model
// depends on: the registry identifies a spoke before it admits it, and a spoke
// that cannot be identified is refused rather than published with no facts.
func TestOnSessionDescribesBeforeDeciding(t *testing.T) {
	t.Parallel()

	t.Run("describe precedes admission", func(t *testing.T) {
		t.Parallel()
		clock := newTestClock()
		r := mustNew(t, Options{FactsPollInterval: time.Hour, Clock: clock.Now})
		s := newFakeSession("prod-eu", 100)

		var seenDuringDescribe int
		s.describeFn = func(n int, known string) (tunnel.Facts, error) {
			seenDuringDescribe = len(r.List())
			return s.facts, nil
		}

		attach(t, r, s)

		if seenDuringDescribe != 0 {
			t.Errorf("registry held %d clusters during Describe, want 0: the entry was published before identification",
				seenDuringDescribe)
		}
		if got := s.describes(); !cmp.Equal(got, []string{""}) {
			t.Errorf("Describe fingerprints = %v, want one call with an empty fingerprint", got)
		}
		if got := r.ConnectedCount(); got != 1 {
			t.Errorf("ConnectedCount = %d, want 1", got)
		}
	})

	t.Run("describe failure rejects the session", func(t *testing.T) {
		t.Parallel()
		r := mustNew(t, Options{FactsPollInterval: time.Hour})
		s := newFakeSession("prod-eu", 100)
		boom := errors.New("spoke exploded")
		s.describeFn = func(int, string) (tunnel.Facts, error) { return tunnel.Facts{}, boom }

		rel, err := r.OnSession(context.Background(), s)
		if !errors.Is(err, ErrRejectedSession) {
			t.Fatalf("OnSession error = %v, want ErrRejectedSession", err)
		}
		if !errors.Is(err, boom) {
			t.Errorf("OnSession error = %v, want it to wrap the Describe failure", err)
		}
		if rel != nil {
			t.Error("OnSession returned a release func for a rejected session")
		}
		if got := r.List(); len(got) != 0 {
			t.Errorf("List = %v, want empty: an unidentified spoke must not be admitted", got)
		}
	})

	t.Run("rejections", func(t *testing.T) {
		t.Parallel()
		r := mustNew(t, Options{FactsPollInterval: time.Hour})

		if _, err := r.OnSession(context.Background(), nil); !errors.Is(err, ErrRejectedSession) {
			t.Errorf("OnSession(nil) error = %v, want ErrRejectedSession", err)
		}
		anon := newFakeSession("", 1)
		if _, err := r.OnSession(context.Background(), anon); !errors.Is(err, ErrRejectedSession) {
			t.Errorf("OnSession(no cert identity) error = %v, want ErrRejectedSession", err)
		}
		if got := len(anon.describes()); got != 0 {
			t.Errorf("Describe called %d times for a session with no identity, want 0", got)
		}
	})

	t.Run("generation falls back to the describe payload", func(t *testing.T) {
		t.Parallel()
		r := mustNew(t, Options{FactsPollInterval: time.Hour})
		s := newFakeSession("prod-eu", 0)
		s.facts.Generation = 777

		attach(t, r, s)

		gen := onlySlot(t, r, "prod-eu").generation
		if gen != 777 {
			t.Errorf("generation = %d, want 777 from the Describe payload", gen)
		}
	})
}

func TestGenerationCAS(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		incumbentGen  int64
		newcomerGen   int64
		wantAdmitted  bool
		wantLiveGen   int64
		wantOldClosed bool
	}{
		{
			name: "newer replaces older", incumbentGen: 100, newcomerGen: 200,
			wantAdmitted: true, wantLiveGen: 200, wantOldClosed: true,
		},
		{
			name: "equal generations replace", incumbentGen: 100, newcomerGen: 100,
			wantAdmitted: true, wantLiveGen: 100, wantOldClosed: true,
		},
		{
			name: "older loses", incumbentGen: 200, newcomerGen: 100,
			wantAdmitted: false, wantLiveGen: 200, wantOldClosed: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			metrics := newCountingMetrics()
			r := mustNew(t, Options{FactsPollInterval: time.Hour, Metrics: metrics})

			old := newFakeSession("prod-eu", tc.incumbentGen)
			attach(t, r, old)
			newer := newFakeSession("prod-eu", tc.newcomerGen)

			_, err := r.OnSession(context.Background(), newer)
			if tc.wantAdmitted {
				if err != nil {
					t.Fatalf("OnSession: %v", err)
				}
			} else {
				if !errors.Is(err, ErrStaleGeneration) {
					t.Fatalf("OnSession error = %v, want ErrStaleGeneration", err)
				}
				if !errors.Is(err, ErrRejectedSession) {
					t.Errorf("ErrStaleGeneration does not wrap ErrRejectedSession: %v", err)
				}
			}

			gen := onlySlot(t, r, "prod-eu").generation
			if gen != tc.wantLiveGen {
				t.Errorf("live generation = %d, want %d", gen, tc.wantLiveGen)
			}

			if tc.wantOldClosed {
				waitFor(t, "the displaced session to be closed", func() bool {
					return len(old.closes()) == 1
				})
				if got := old.closes(); !cmp.Equal(got, []string{ReplacedReason}) {
					t.Errorf("close reasons = %v, want [%s]", got, ReplacedReason)
				}
			} else if got := old.closes(); len(got) != 0 {
				t.Errorf("incumbent was closed %v; the loser of the race must be", got)
			}

			if got := r.ConnectedCount(); got != 1 {
				t.Errorf("ConnectedCount = %d, want exactly one live session", got)
			}
			if !metrics.isConnected("prod-eu") {
				t.Error("spoke_connected gauge is false while a session is live")
			}
		})
	}
}

// TestGenerationCASRace drives the reconnect race with real goroutines. The
// invariant is not "whoever wins" but "the newer generation is always the one
// left standing", regardless of which goroutine reaches the lock first.
func TestGenerationCASRace(t *testing.T) {
	t.Parallel()

	for i := range 50 {
		r := mustNew(t, Options{FactsPollInterval: time.Hour})
		older := newFakeSession("prod-eu", 100)
		newer := newFakeSession("prod-eu", 200)

		var wg sync.WaitGroup
		errs := make([]error, 2)
		start := make(chan struct{})
		for j, s := range []*fakeSession{older, newer} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, errs[j] = r.OnSession(context.Background(), s)
			}()
		}
		close(start)
		wg.Wait()

		sl := onlySlot(t, r, "prod-eu")
		gen := sl.generation
		live := sl.session

		if gen != 200 {
			t.Fatalf("iteration %d: live generation = %d, want the newer 200", i, gen)
		}
		if live != tunnel.Session(newer) {
			t.Fatalf("iteration %d: live session is not the newer one", i)
		}
		if errs[1] != nil {
			t.Fatalf("iteration %d: the newer session was rejected: %v", i, errs[1])
		}
		// The older session either lost the CAS outright or was admitted first
		// and then displaced; exactly one of those two must have happened.
		lostCAS := errors.Is(errs[0], ErrStaleGeneration)
		if lostCAS {
			if got := older.closes(); len(got) != 0 {
				t.Fatalf("iteration %d: a rejected session was also closed: %v", i, got)
			}
			continue
		}
		if errs[0] != nil {
			t.Fatalf("iteration %d: unexpected error for the older session: %v", i, errs[0])
		}
		waitFor(t, "the displaced session to be closed", func() bool {
			return len(older.closes()) == 1
		})
		if got := older.closes(); !cmp.Equal(got, []string{ReplacedReason}) {
			t.Fatalf("iteration %d: close reasons = %v, want [%s]", i, got, ReplacedReason)
		}
	}
}

// TestCertificateIdentityWins is the registry's half of security invariant 9:
// nothing self-reported may override the certificate.
func TestCertificateIdentityWins(t *testing.T) {
	t.Parallel()

	t.Run("on admission", func(t *testing.T) {
		t.Parallel()
		metrics := newCountingMetrics()
		r := mustNew(t, Options{FactsPollInterval: time.Hour, Metrics: metrics})
		s := newFakeSession("prod-eu", 100)
		s.facts.Cluster.ID = "prod-us" // a spoke claiming somebody else's name

		attach(t, r, s)

		c, ok := r.Cluster("prod-eu")
		if !ok {
			t.Fatal("Cluster(prod-eu) not found; the certificate identity was not used as the key")
		}
		if c.ID != "prod-eu" {
			t.Errorf("Cluster.ID = %q, want the certificate's prod-eu", c.ID)
		}
		if _, ok := r.Cluster("prod-us"); ok {
			t.Error("the self-reported cluster id was admitted as an entry")
		}
		if got := metrics.mismatches("prod-eu"); got != 1 {
			t.Errorf("IdentityMismatch(prod-eu) = %d, want 1", got)
		}
		if got := metrics.mismatches("prod-us"); got != 0 {
			t.Errorf("IdentityMismatch(prod-us) = %d; the metric label must never carry the reported id", got)
		}
		if exp, ok := metrics.expiry("prod-eu"); !ok || !exp.Equal(s.ident.CertNotAfter) {
			t.Errorf("SpokeCertExpiry = %v/%v, want %v", exp, ok, s.ident.CertNotAfter)
		}
	})

	t.Run("on every facts refresh", func(t *testing.T) {
		t.Parallel()
		metrics := newCountingMetrics()
		r := mustNew(t, Options{FactsPollInterval: time.Millisecond, Metrics: metrics})
		s := newFakeSession("prod-eu", 100)
		s.describeFn = func(n int, known string) (tunnel.Facts, error) {
			f := s.facts
			f.Fingerprint = fmt.Sprintf("fp-%d", n)
			f.Changed = true
			f.Cluster.ID = "prod-us"
			return f, nil
		}
		attach(t, r, s)
		t.Cleanup(func() { r.Close("test") })

		// A spoke that reports the right id once and a different one later is
		// exactly what the counter exists to surface, so it must keep counting.
		waitFor(t, "repeat identity mismatches", func() bool {
			return metrics.mismatches("prod-eu") >= 3
		})
		c, _ := r.Cluster("prod-eu")
		if c.ID != "prod-eu" {
			t.Errorf("Cluster.ID = %q after refresh, want prod-eu", c.ID)
		}
	})

	t.Run("a matching reported id is not a mismatch", func(t *testing.T) {
		t.Parallel()
		metrics := newCountingMetrics()
		r := mustNew(t, Options{FactsPollInterval: time.Hour, Metrics: metrics})
		attach(t, r, newFakeSession("prod-eu", 100))
		if got := metrics.mismatches("prod-eu"); got != 0 {
			t.Errorf("IdentityMismatch = %d, want 0", got)
		}
	})
}

func TestStateMachine(t *testing.T) {
	t.Parallel()

	t.Run("connected and degraded", func(t *testing.T) {
		t.Parallel()
		clock := newTestClock()
		r := mustNew(t, Options{FactsPollInterval: time.Hour, Clock: clock.Now})

		ok := newFakeSession("prod-eu", 100)
		bad := newFakeSession("prod-us", 100)
		bad.facts.Cluster.Prometheus = fleet.PrometheusInfo{
			Reachable:         false,
			UnreachableReason: "connection refused",
		}
		attach(t, r, ok)
		attach(t, r, bad)

		if c, _ := r.Cluster("prod-eu"); c.State != fleet.StateConnected {
			t.Errorf("state = %q, want connected", c.State)
		}
		c, _ := r.Cluster("prod-us")
		if c.State != fleet.StateDegraded {
			t.Errorf("state = %q, want degraded when the spoke cannot reach Prometheus", c.State)
		}
		if c.Prometheus.UnreachableReason != "connection refused" {
			t.Errorf("UnreachableReason = %q, want it preserved for the agent", c.Prometheus.UnreachableReason)
		}
		// A degraded cluster still holds a tunnel, so it is still routable.
		if _, err := r.Session("prod-us"); err != nil {
			t.Errorf("Session(degraded) = %v, want a live session", err)
		}
		if got := r.ConnectedCount(); got != 2 {
			t.Errorf("ConnectedCount = %d, want 2: degraded still holds a tunnel", got)
		}
	})

	t.Run("disconnected inside the grace window then absent", func(t *testing.T) {
		t.Parallel()
		clock := newTestClock()
		metrics := newCountingMetrics()
		r := mustNew(t, Options{
			FactsPollInterval: time.Hour,
			DisconnectGrace:   5 * time.Minute,
			Clock:             clock.Now,
			Metrics:           metrics,
		})
		s := newFakeSession("prod-eu", 100)
		release := attach(t, r, s)
		connectedAt := clock.Now()

		clock.Advance(30 * time.Second)
		release()
		release() // release is idempotent

		c, ok := r.Cluster("prod-eu")
		if !ok {
			t.Fatal("Cluster gone immediately after release; the grace window did not apply")
		}
		if c.State != fleet.StateDisconnected {
			t.Errorf("state = %q, want disconnected", c.State)
		}
		if want := connectedAt.Add(30 * time.Second); !c.LastSeen.Equal(want) {
			t.Errorf("LastSeen = %s, want %s", c.LastSeen, want)
		}
		if !c.ConnectedSince.IsZero() {
			t.Errorf("ConnectedSince = %s, want zero once the tunnel is gone", c.ConnectedSince)
		}
		if got := r.ConnectedCount(); got != 0 {
			t.Errorf("ConnectedCount = %d, want 0", got)
		}
		if metrics.isConnected("prod-eu") {
			t.Error("spoke_connected gauge is still true after release")
		}
		if n, _ := metrics.lastSpokesConnected(); n != 0 {
			t.Errorf("spokes_connected = %d, want 0", n)
		}

		// Inside the window a caller learns "not connected" but not "unknown":
		// the distinction is the whole point of keeping the entry.
		_, err := r.Session("prod-eu")
		if !errors.Is(err, tunnel.ErrNotConnected) {
			t.Errorf("Session error = %v, want tunnel.ErrNotConnected", err)
		}
		if errors.Is(err, ErrUnknownCluster) {
			t.Errorf("Session error = %v, must not report an in-grace cluster as unknown", err)
		}
		if got := r.List(); len(got) != 1 {
			t.Errorf("List = %v, want the disconnected cluster to still be listed", got)
		}

		// Exactly at the boundary the entry is still present.
		clock.Advance(5 * time.Minute)
		if _, ok := r.Cluster("prod-eu"); !ok {
			t.Error("entry evicted at exactly LastSeen+grace; the window is inclusive")
		}

		clock.Advance(time.Nanosecond)
		if _, ok := r.Cluster("prod-eu"); ok {
			t.Error("entry still present past the grace window")
		}
		if got := r.List(); len(got) != 0 {
			t.Errorf("List = %v, want empty past the grace window", got)
		}
		if got := r.Nearest("prod-eu", 5); len(got) != 0 {
			t.Errorf("Nearest = %v, want no suggestion for a forgotten cluster", got)
		}
		_, err = r.Session("prod-eu")
		if !errors.Is(err, ErrUnknownCluster) || !errors.Is(err, tunnel.ErrNotConnected) {
			t.Errorf("Session error = %v, want both ErrUnknownCluster and tunnel.ErrNotConnected", err)
		}

		// Read paths filter it, but only the sweep reclaims the memory.
		if got := entryCount(r); got != 1 {
			t.Errorf("entryCount = %d, want the expired entry still resident before a sweep", got)
		}
		if n := r.sweep(clock.Now()); n != 1 {
			t.Errorf("sweep = %d, want 1 eviction", n)
		}
		if got := entryCount(r); got != 0 {
			t.Errorf("entryCount = %d after sweep, want 0", got)
		}
	})

	t.Run("negative grace forgets immediately", func(t *testing.T) {
		t.Parallel()
		clock := newTestClock()
		r := mustNew(t, Options{
			FactsPollInterval: time.Hour,
			DisconnectGrace:   -1,
			Clock:             clock.Now,
		})
		release := attach(t, r, newFakeSession("prod-eu", 100))
		release()

		if _, ok := r.Cluster("prod-eu"); ok {
			t.Error("cluster retained after release with the grace window disabled")
		}
		if got := entryCount(r); got != 0 {
			t.Errorf("entryCount = %d, want 0", got)
		}
	})

	t.Run("reconnect inside the grace window re-derives everything", func(t *testing.T) {
		t.Parallel()
		clock := newTestClock()
		r := mustNew(t, Options{
			FactsPollInterval: time.Hour,
			DisconnectGrace:   time.Hour,
			Clock:             clock.Now,
		})
		first := newFakeSession("prod-eu", 100)
		first.facts.Cluster.DisplayName = "stale name"
		release := attach(t, r, first)
		clock.Advance(time.Minute)
		release()

		second := newFakeSession("prod-eu", 200)
		second.facts.Cluster.DisplayName = "fresh name"
		attach(t, r, second)

		c, _ := r.Cluster("prod-eu")
		if c.DisplayName != "fresh name" {
			t.Errorf("DisplayName = %q, want the fresh Describe to be authoritative", c.DisplayName)
		}
		if c.State != fleet.StateConnected {
			t.Errorf("state = %q, want connected", c.State)
		}
		if !c.ConnectedSince.Equal(clock.Now()) {
			t.Errorf("ConnectedSince = %s, want the reconnect time %s", c.ConnectedSince, clock.Now())
		}
	})

	t.Run("release after replacement does not evict the successor", func(t *testing.T) {
		t.Parallel()
		r := mustNew(t, Options{FactsPollInterval: time.Hour})
		old := newFakeSession("prod-eu", 100)
		releaseOld := attach(t, r, old)
		newer := newFakeSession("prod-eu", 200)
		attach(t, r, newer)

		releaseOld()

		if got := r.ConnectedCount(); got != 1 {
			t.Fatalf("ConnectedCount = %d, want 1: a slow release evicted its successor", got)
		}
		s, err := r.Session("prod-eu")
		if err != nil {
			t.Fatalf("Session: %v", err)
		}
		if s != tunnel.Session(newer) {
			t.Error("the successor session was replaced by a stale release")
		}
	})

	t.Run("unknown cluster", func(t *testing.T) {
		t.Parallel()
		r := mustNew(t, Options{FactsPollInterval: time.Hour})
		if _, ok := r.Cluster("nope"); ok {
			t.Error("Cluster reported a cluster that never connected")
		}
		_, err := r.Session("nope")
		if !errors.Is(err, ErrUnknownCluster) || !errors.Is(err, tunnel.ErrNotConnected) {
			t.Errorf("Session error = %v, want ErrUnknownCluster and tunnel.ErrNotConnected", err)
		}
	})
}

func TestVisibleIfConnectedRequiresEveryLocalTunnel(t *testing.T) {
	t.Parallel()
	r := mustNew(t, Options{FactsPollInterval: time.Hour})
	p := &fleet.Principal{Scope: &fleet.Scope{Clusters: fleet.ClusterScope{Allow: []string{"west"}}}}
	expected := []string{"west", "east"}
	attach(t, r, newFakeSession("west", 1))
	attach(t, r, newFakeSession("other", 1))

	check := func(ready bool) {
		t.Helper()
		got, ok := r.VisibleIfConnected(p, expected)
		if ok != ready || (!ready && len(got) != 0) || (ready && !slices.Equal(ids(got), []string{"west"})) {
			t.Fatalf("VisibleIfConnected = %v, %v; want scoped inventory only when ready=%v", ids(got), ok, ready)
		}
	}
	check(false)
	s := newFakeSession("east", 1)
	s.facts.Cluster.Prometheus.Reachable = false
	release := attach(t, r, s)
	check(true)
	release()
	check(false) // The disconnect-grace snapshot has no live tunnel.
	attach(t, r, newFakeSession("east", 2))
	check(true)
}

func TestVisible(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	r := mustNew(t, Options{FactsPollInterval: time.Hour, Clock: clock.Now})
	for id, labels := range map[string]map[string]string{
		"prod-eu":  {"env": "prod", "region": "eu"},
		"prod-us":  {"env": "prod", "region": "us"},
		"stage-eu": {"env": "stage", "region": "eu"},
	} {
		s := newFakeSession(id, 100)
		s.facts.Cluster.Labels = labels
		attach(t, r, s)
	}

	scoped := func(s *fleet.Scope) *fleet.Principal {
		return &fleet.Principal{KID: "k1", Class: fleet.ClassAgent, Role: fleet.RoleViewer, Scope: s}
	}

	tests := []struct {
		name string
		p    *fleet.Principal
		want []string
	}{
		{name: "nil principal sees nothing", p: nil},
		{name: "nil scope sees nothing", p: &fleet.Principal{KID: "k1"}},
		{name: "empty scope sees nothing", p: scoped(&fleet.Scope{})},
		{
			name: "wildcard allow",
			p:    scoped(&fleet.Scope{Clusters: fleet.ClusterScope{Allow: []string{"*"}}}),
			want: []string{"prod-eu", "prod-us", "stage-eu"},
		},
		{
			name: "explicit allow",
			p:    scoped(&fleet.Scope{Clusters: fleet.ClusterScope{Allow: []string{"prod-us", "absent"}}}),
			want: []string{"prod-us"},
		},
		{
			name: "label selector",
			p: scoped(&fleet.Scope{Clusters: fleet.ClusterScope{
				MatchLabels: map[string]string{"env": "prod"},
			}}),
			want: []string{"prod-eu", "prod-us"},
		},
		{
			name: "label selectors are conjunctive",
			p: scoped(&fleet.Scope{Clusters: fleet.ClusterScope{
				MatchLabels: map[string]string{"env": "prod", "region": "eu"},
			}}),
			want: []string{"prod-eu"},
		},
		{
			name: "deny beats wildcard allow",
			p: scoped(&fleet.Scope{Clusters: fleet.ClusterScope{
				Allow: []string{"*"},
				Deny:  []string{"prod-us"},
			}}),
			want: []string{"prod-eu", "stage-eu"},
		},
		{
			name: "deny beats explicit allow",
			p: scoped(&fleet.Scope{Clusters: fleet.ClusterScope{
				Allow: []string{"prod-eu", "prod-us"},
				Deny:  []string{"prod-eu"},
			}}),
			want: []string{"prod-us"},
		},
		{
			name: "deny beats a matching label selector",
			p: scoped(&fleet.Scope{Clusters: fleet.ClusterScope{
				MatchLabels: map[string]string{"env": "prod"},
				Deny:        []string{"prod-eu", "prod-us"},
			}}),
		},
		{
			name: "allow and label selector must both hold",
			p: scoped(&fleet.Scope{Clusters: fleet.ClusterScope{
				Allow:       []string{"prod-eu", "stage-eu"},
				MatchLabels: map[string]string{"env": "prod"},
			}}),
			want: []string{"prod-eu"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := ids(r.Visible(tc.p))
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("Visible (-want +got):\n%s", diff)
			}
		})
	}
}

// ids projects cluster IDs, returning nil for an empty result so that a
// cmp.Diff against a nil "want" reads naturally.
func ids(cs []fleet.Cluster) []string {
	if len(cs) == 0 {
		return nil
	}
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.ID
	}
	return out
}

func TestListIsSortedAndCopied(t *testing.T) {
	t.Parallel()

	r := mustNew(t, Options{FactsPollInterval: time.Hour})
	for _, id := range []string{"zulu", "alpha", "mike"} {
		attach(t, r, newFakeSession(id, 100))
	}

	got := r.List()
	if diff := cmp.Diff([]string{"alpha", "mike", "zulu"}, ids(got)); diff != "" {
		t.Errorf("List order (-want +got):\n%s", diff)
	}

	// Mutating what a caller was handed must not reach registry state.
	got[0].DisplayName = "tampered"
	got[0].Labels["env"] = "tampered"
	got[0].Labels["injected"] = "yes"

	fresh, _ := r.Cluster("alpha")
	if fresh.DisplayName == "tampered" {
		t.Error("Cluster.DisplayName was mutated through a returned copy")
	}
	if diff := cmp.Diff(map[string]string{"env": "prod"}, fresh.Labels); diff != "" {
		t.Errorf("Labels were mutated through a returned copy (-want +got):\n%s", diff)
	}
}

func TestCopyClusterDeepCopiesEverySliceAndMap(t *testing.T) {
	t.Parallel()

	r := mustNew(t, Options{FactsPollInterval: time.Hour})
	s := newFakeSession("prod-eu", 100)
	s.facts.Cluster.Prometheus = fleet.PrometheusInfo{
		Reachable:      true,
		ExternalLabels: map[string]string{"cluster": "prod-eu"},
		Jobs:           []string{"api", "node"},
		Namespaces:     []string{"monitoring"},
		MetricPrefixes: []string{"kube_"},
	}
	attach(t, r, s)

	c, _ := r.Cluster("prod-eu")
	c.Prometheus.ExternalLabels["cluster"] = "tampered"
	c.Prometheus.Jobs[0] = "tampered"
	c.Prometheus.Namespaces[0] = "tampered"
	c.Prometheus.MetricPrefixes[0] = "tampered"

	again, _ := r.Cluster("prod-eu")
	want := fleet.PrometheusInfo{
		Reachable:      true,
		ExternalLabels: map[string]string{"cluster": "prod-eu"},
		Jobs:           []string{"api", "node"},
		Namespaces:     []string{"monitoring"},
		MetricPrefixes: []string{"kube_"},
	}
	if diff := cmp.Diff(want, again.Prometheus); diff != "" {
		t.Errorf("registry state after mutating a copy (-want +got):\n%s", diff)
	}
}

func TestFactsPolling(t *testing.T) {
	t.Parallel()

	t.Run("unchanged fingerprint refreshes only LastSeen", func(t *testing.T) {
		t.Parallel()
		clock := newTestClock()
		r := mustNew(t, Options{FactsPollInterval: time.Millisecond, Clock: clock.Now})
		t.Cleanup(func() { r.Close("test") })

		s := newFakeSession("prod-eu", 100)
		s.describeFn = func(n int, known string) (tunnel.Facts, error) {
			if n == 0 {
				return s.facts, nil
			}
			clock.Advance(time.Minute)
			return tunnel.Facts{Fingerprint: known, Changed: false}, nil
		}
		attach(t, r, s)
		before, _ := r.Cluster("prod-eu")

		waitFor(t, "LastSeen to advance", func() bool {
			c, _ := r.Cluster("prod-eu")
			return c.LastSeen.After(before.LastSeen)
		})

		after, _ := r.Cluster("prod-eu")
		want := before
		want.LastSeen = after.LastSeen
		if diff := cmp.Diff(want, after); diff != "" {
			t.Errorf("an unchanged fingerprint altered more than LastSeen (-want +got):\n%s", diff)
		}
		// Every poll must offer the fingerprint the registry already holds,
		// which is what lets an unchanged spoke answer with Changed=false.
		calls := s.describes()
		if len(calls) < 2 {
			t.Fatalf("Describe calls = %v, want at least two", calls)
		}
		if calls[0] != "" {
			t.Errorf("admission Describe fingerprint = %q, want empty", calls[0])
		}
		for _, got := range calls[1:] {
			if got != "fp-1" {
				t.Errorf("poll Describe fingerprint = %q, want fp-1", got)
			}
		}
	})

	t.Run("a changed fingerprint replaces the facts", func(t *testing.T) {
		t.Parallel()
		clock := newTestClock()
		r := mustNew(t, Options{FactsPollInterval: time.Millisecond, Clock: clock.Now})
		t.Cleanup(func() { r.Close("test") })

		s := newFakeSession("prod-eu", 100)
		s.describeFn = func(n int, known string) (tunnel.Facts, error) {
			if n == 0 {
				return s.facts, nil
			}
			clock.Advance(time.Minute)
			return tunnel.Facts{
				Fingerprint: "fp-2",
				Changed:     true,
				Cluster: fleet.Cluster{
					ID:          "prod-eu",
					DisplayName: "renamed",
					Labels:      map[string]string{"env": "canary"},
					// The registry must recompute the state from the new facts.
					Prometheus: fleet.PrometheusInfo{
						Reachable:         false,
						UnreachableReason: "dial tcp: refused",
					},
					// A spoke cannot dictate these; the certificate and the
					// attach time own them.
					CertNotAfter:   time.Unix(1, 0).UTC(),
					ConnectedSince: time.Unix(2, 0).UTC(),
					LastSeen:       time.Unix(3, 0).UTC(),
				},
			}, nil
		}
		attach(t, r, s)
		admitted, _ := r.Cluster("prod-eu")

		waitFor(t, "the new facts to be applied", func() bool {
			c, _ := r.Cluster("prod-eu")
			return c.DisplayName == "renamed"
		})

		got, _ := r.Cluster("prod-eu")
		want := fleet.Cluster{
			ID:             "prod-eu",
			DisplayName:    "renamed",
			Labels:         map[string]string{"env": "canary"},
			State:          fleet.StateDegraded,
			LastSeen:       got.LastSeen,
			ConnectedSince: admitted.ConnectedSince,
			CertNotAfter:   s.ident.CertNotAfter,
			Prometheus: fleet.PrometheusInfo{
				Reachable:         false,
				UnreachableReason: "dial tcp: refused",
			},
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("refreshed cluster (-want +got):\n%s", diff)
		}
		if !got.LastSeen.After(admitted.LastSeen) {
			t.Errorf("LastSeen = %s, want it to advance past %s", got.LastSeen, admitted.LastSeen)
		}
		waitFor(t, "the new fingerprint to be offered upstream", func() bool {
			calls := s.describes()
			return len(calls) > 0 && calls[len(calls)-1] == "fp-2"
		})
	})

	t.Run("a failed poll does not evict or alter the cluster", func(t *testing.T) {
		t.Parallel()
		clock := newTestClock()
		r := mustNew(t, Options{FactsPollInterval: time.Millisecond, Clock: clock.Now})
		t.Cleanup(func() { r.Close("test") })

		s := newFakeSession("prod-eu", 100)
		var polls atomic.Int64
		s.describeFn = func(n int, known string) (tunnel.Facts, error) {
			if n == 0 {
				return s.facts, nil
			}
			polls.Add(1)
			clock.Advance(time.Minute)
			return tunnel.Facts{}, errors.New("spoke is wedged")
		}
		attach(t, r, s)
		before, _ := r.Cluster("prod-eu")

		waitFor(t, "several failed polls", func() bool { return polls.Load() >= 3 })

		got, ok := r.Cluster("prod-eu")
		if !ok {
			t.Fatal("a failing Describe evicted the cluster; liveness belongs to the keepalive")
		}
		if diff := cmp.Diff(before, got); diff != "" {
			t.Errorf("cluster changed after failed polls (-want +got):\n%s", diff)
		}
		if _, err := r.Session("prod-eu"); err != nil {
			t.Errorf("Session = %v, want the cluster to stay routable", err)
		}
	})

	t.Run("polling stops when the session ends", func(t *testing.T) {
		t.Parallel()
		r := mustNew(t, Options{FactsPollInterval: time.Millisecond})
		s := newFakeSession("prod-eu", 100)
		attach(t, r, s)

		if err := s.Close("gone"); err != nil {
			t.Fatalf("Close: %v", err)
		}
		waitFor(t, "the poller to notice the closed session", func() bool {
			done := make(chan struct{})
			go func() { r.wg.Wait(); close(done) }()
			select {
			case <-done:
				return true
			case <-time.After(50 * time.Millisecond):
				return false
			}
		})
	})

	t.Run("facts for a replaced slot are discarded", func(t *testing.T) {
		t.Parallel()
		r := mustNew(t, Options{FactsPollInterval: time.Hour})
		old := newFakeSession("prod-eu", 100)
		attach(t, r, old)
		key, stale := soleSlot(t, r, "prod-eu")

		attach(t, r, newFakeSession("prod-eu", 200))

		r.applyFacts(t.Context(), "prod-eu", key, stale, tunnel.Facts{
			Fingerprint: "zombie",
			Changed:     true,
			Cluster:     fleet.Cluster{DisplayName: "resurrected"},
		})

		c, _ := r.Cluster("prod-eu")
		if c.DisplayName == "resurrected" {
			t.Error("a displaced session's facts were applied to its successor's slot")
		}
	})
}

func TestRunSweeps(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	r := mustNew(t, Options{
		FactsPollInterval: time.Hour,
		DisconnectGrace:   time.Minute,
		SweepInterval:     time.Millisecond,
		Clock:             clock.Now,
	})
	release := attach(t, r, newFakeSession("prod-eu", 100))
	release()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx) }()

	clock.Advance(2 * time.Minute)
	waitFor(t, "the sweeper to evict the expired entry", func() bool { return entryCount(r) == 0 })

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run did not return after ctx was cancelled")
	}
}

func TestRunStopsOnClose(t *testing.T) {
	t.Parallel()

	r := mustNew(t, Options{SweepInterval: time.Millisecond})
	done := make(chan struct{})
	go func() { defer close(done); r.Run(context.Background()) }()
	r.Close("shutdown")
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run did not return after Close")
	}
}

func TestClose(t *testing.T) {
	t.Parallel()

	t.Run("closes every session and refuses new ones", func(t *testing.T) {
		t.Parallel()
		metrics := newCountingMetrics()
		log := &recordingHandler{}
		r := mustNew(t, Options{FactsPollInterval: time.Millisecond, Metrics: metrics, Logger: slog.New(log)})
		a := newFakeSession("prod-eu", 100)
		b := newFakeSession("prod-us", 100)
		b.closeErr = errors.New("already gone") // logged, never propagated
		attach(t, r, a)
		attach(t, r, b)

		r.Close("hub-shutdown")

		for _, s := range []*fakeSession{a, b} {
			if got := s.closes(); !cmp.Equal(got, []string{"hub-shutdown"}) {
				t.Errorf("%s close reasons = %v, want [hub-shutdown]", s.ident.ClusterID, got)
			}
		}
		// b's (prod-us) Close error must be logged, and a's (prod-eu) clean
		// Close must not be: a warning on the successful close would be
		// noise, and silence on the failing one would hide a real problem.
		// Checking the cluster attribute, not just the count, catches a
		// mutant that logs on success instead of failure -- both give
		// exactly one warning, just attributed to the wrong session.
		if clusters := log.stringAttrs("registry: closing session", "cluster"); !cmp.Equal(clusters, []string{"prod-us"}) {
			t.Errorf("closeSession warnings for cluster = %v, want [prod-us] (prod-eu's close succeeded and must stay quiet)", clusters)
		}
		if got := r.ConnectedCount(); got != 0 {
			t.Errorf("ConnectedCount = %d, want 0", got)
		}
		if got := r.List(); len(got) != 0 {
			t.Errorf("List = %v, want empty", got)
		}
		if n, _ := metrics.lastSpokesConnected(); n != 0 {
			t.Errorf("spokes_connected = %d, want 0", n)
		}
		if metrics.isConnected("prod-eu") || metrics.isConnected("prod-us") {
			t.Error("a spoke_connected gauge is still true after Close")
		}

		_, err := r.OnSession(context.Background(), newFakeSession("prod-eu", 300))
		if !errors.Is(err, ErrClosed) || !errors.Is(err, ErrRejectedSession) {
			t.Errorf("OnSession after Close = %v, want ErrClosed and ErrRejectedSession", err)
		}

		r.Close("again") // idempotent
		if got := len(a.closes()); got != 1 {
			t.Errorf("session closed %d times, want 1", got)
		}
	})

	t.Run("a session admitted concurrently with Close is rejected or closed", func(t *testing.T) {
		t.Parallel()
		for range 30 {
			r := mustNew(t, Options{FactsPollInterval: time.Hour})
			s := newFakeSession("prod-eu", 100)
			var wg sync.WaitGroup
			wg.Add(2)
			var attachErr error
			go func() { defer wg.Done(); _, attachErr = r.OnSession(context.Background(), s) }()
			go func() { defer wg.Done(); r.Close("hub-shutdown") }()
			wg.Wait()

			if attachErr == nil && len(s.closes()) == 0 && r.ConnectedCount() != 0 {
				t.Fatal("a session admitted during Close was left open and unregistered")
			}
			if got := r.ConnectedCount(); got != 0 {
				t.Fatalf("ConnectedCount = %d after Close, want 0", got)
			}
		}
	})
}

// TestConcurrentAccess hammers every read path while sessions attach and
// detach. Its job is to be run under -race; the assertions are secondary to
// that.
func TestConcurrentAccess(t *testing.T) {
	t.Parallel()

	r := mustNew(t, Options{FactsPollInterval: time.Millisecond, DisconnectGrace: time.Minute})
	t.Cleanup(func() { r.Close("test") })

	p := &fleet.Principal{
		KID:   "k1",
		Class: fleet.ClassAgent,
		Scope: &fleet.Scope{Clusters: fleet.ClusterScope{Allow: []string{"*"}, Deny: []string{"c3"}}},
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup

	for w := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id := fmt.Sprintf("c%d", w)
			for {
				select {
				case <-stop:
					return
				default:
				}
				s := newFakeSession(id, time.Now().UnixNano())
				rel, err := r.OnSession(context.Background(), s)
				if err != nil {
					continue
				}
				rel()
			}
		}()
	}

	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				for _, c := range r.List() {
					// Writing through the copy must never be observable.
					c.Labels["scribble"] = "1"
					c.Prometheus.Jobs = append(c.Prometheus.Jobs, "scribble")
				}
				for _, c := range r.Visible(p) {
					if c.ID == "c3" {
						t.Errorf("Visible returned a denied cluster %q", c.ID)
						return
					}
				}
				_, _ = r.Session("c0")
				_, _ = r.Cluster("c1")
				_ = r.Nearest("c", 3)
				_ = r.ConnectedCount()
			}
		}()
	}

	time.Sleep(150 * time.Millisecond)
	close(stop)
	wg.Wait()

	for _, c := range r.List() {
		if _, ok := c.Labels["scribble"]; ok {
			t.Errorf("cluster %q: registry state was mutated through a returned copy", c.ID)
		}
		for _, j := range c.Prometheus.Jobs {
			if j == "scribble" {
				t.Errorf("cluster %q: Jobs was mutated through a returned copy", c.ID)
			}
		}
	}
}

// TestOnSessionClosedDuringDescribe covers the second closed check, the one
// taken under the write lock. The first check cannot be trusted on its own: a
// Describe takes real time, and a hub shutting down during it must not end up
// with a live session in an emptied registry.
func TestOnSessionClosedDuringDescribe(t *testing.T) {
	t.Parallel()

	r := mustNew(t, Options{FactsPollInterval: time.Hour})
	s := newFakeSession("prod-eu", 100)
	s.describeFn = func(int, string) (tunnel.Facts, error) {
		r.Close("hub-shutdown")
		return s.facts, nil
	}

	_, err := r.OnSession(context.Background(), s)
	if !errors.Is(err, ErrClosed) || !errors.Is(err, ErrRejectedSession) {
		t.Fatalf("OnSession error = %v, want ErrClosed and ErrRejectedSession", err)
	}
	if got := entryCount(r); got != 0 {
		t.Errorf("entryCount = %d, want 0", got)
	}
	if got := r.ConnectedCount(); got != 0 {
		t.Errorf("ConnectedCount = %d, want 0", got)
	}
}

// TestSweepKeepsPresentEntries makes sure the sweeper is a garbage collector
// and not a reaper: it must walk past everything that is still visible.
func TestSweepKeepsPresentEntries(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	log := &recordingHandler{}
	r := mustNew(t, Options{
		FactsPollInterval: time.Hour,
		DisconnectGrace:   time.Minute,
		Clock:             clock.Now,
		Logger:            slog.New(log),
	})
	attach(t, r, newFakeSession("live", 100))
	releaseRecent := attach(t, r, newFakeSession("recent", 100))
	releaseOld := attach(t, r, newFakeSession("expired", 100))
	releaseOld()
	clock.Advance(90 * time.Second)
	releaseRecent()

	if n := r.sweep(clock.Now()); n != 1 {
		t.Fatalf("sweep = %d, want exactly the expired entry", n)
	}
	if diff := cmp.Diff([]string{"live", "recent"}, ids(r.List())); diff != "" {
		t.Errorf("List after sweep (-want +got):\n%s", diff)
	}
	evicted := 0
	for _, m := range log.messages() {
		if m == "registry: evicted clusters past the disconnect grace window" {
			evicted++
		}
	}
	if evicted != 1 {
		t.Errorf("sweep that evicted one entry logged %d eviction messages, want 1", evicted)
	}

	if n := r.sweep(clock.Now()); n != 0 {
		t.Errorf("sweep = %d on a clean registry, want 0", n)
	}
	evicted = 0
	for _, m := range log.messages() {
		if m == "registry: evicted clusters past the disconnect grace window" {
			evicted++
		}
	}
	if evicted != 1 {
		t.Errorf("a no-op sweep logged an eviction message; total is now %d, want still 1", evicted)
	}
}

// TestNopMetricsIsInert is the default Options.Metrics, so it has to be safe to
// call rather than merely present.
func TestNopMetricsIsInert(t *testing.T) {
	t.Parallel()

	var m Metrics = NopMetrics{}
	m.SpokeConnected("prod-eu", true)
	m.SpokesConnected(1)
	m.SpokeCertExpiry("prod-eu", time.Now())
	m.IdentityMismatch("prod-eu")

	r := mustNew(t, Options{FactsPollInterval: time.Hour})
	if _, ok := r.metrics.(NopMetrics); !ok {
		t.Errorf("default metrics = %T, want NopMetrics", r.metrics)
	}
}

func TestPollFactsStopsWhenRegistryCloses(t *testing.T) {
	t.Parallel()
	r := mustNew(t, Options{FactsPollInterval: time.Hour})
	close(r.done)
	s := newFakeSession("prod", 1)
	r.wg.Add(1)
	r.pollFacts(context.Background(), "prod", "key", &slot{}, s)
	r.wg.Wait()
	if got := s.describes(); len(got) != 0 {
		t.Errorf("pollFacts called Describe after registry close: %v", got)
	}
}

// TestSiblingPods exercises a cluster running more than one spoke pod for its
// own availability: [Registry] must pool their sessions rather than evicting
// one every time the other reconnects, since every operation a spoke serves
// is a read-only, idempotent Prometheus query and siblings are interchangeable.
func TestSiblingPods(t *testing.T) {
	t.Parallel()

	t.Run("two sibling pods coexist", func(t *testing.T) {
		t.Parallel()
		metrics := newCountingMetrics()
		r := mustNew(t, Options{FactsPollInterval: time.Hour, Metrics: metrics})
		a := newFakeSessionInstance("prod-eu", 100, "pod-a")
		b := newFakeSessionInstance("prod-eu", 100, "pod-b")

		attach(t, r, a)
		attach(t, r, b)

		if got := poolSize(r, "prod-eu"); got != 2 {
			t.Fatalf("poolSize = %d, want 2: a second pod must join the pool, not evict the first", got)
		}
		// ConnectedCount is a cluster count, not a session count: two pods
		// backing one cluster still count as one connected cluster.
		if got := r.ConnectedCount(); got != 1 {
			t.Errorf("ConnectedCount = %d, want 1", got)
		}
		if got := metrics.sessions("prod-eu"); got != 2 {
			t.Errorf("SessionsPerCluster = %d, want 2", got)
		}
		if got := a.closes(); len(got) != 0 {
			t.Errorf("pod-a was closed %v; a sibling joining must never evict it", got)
		}
		if got := b.closes(); len(got) != 0 {
			t.Errorf("pod-b was closed %v; a sibling joining must never evict itself", got)
		}
	})

	t.Run("same pod reconnecting still replaces", func(t *testing.T) {
		t.Parallel()
		r := mustNew(t, Options{FactsPollInterval: time.Hour})
		old := newFakeSessionInstance("prod-eu", 100, "pod-a")
		attach(t, r, old)
		newer := newFakeSessionInstance("prod-eu", 200, "pod-a")
		attach(t, r, newer)

		if got := poolSize(r, "prod-eu"); got != 1 {
			t.Fatalf("poolSize = %d, want 1: a reconnect of the same pod must replace, not add", got)
		}
		waitFor(t, "the displaced session to be closed", func() bool {
			return len(old.closes()) == 1
		})
		if got := old.closes(); !cmp.Equal(got, []string{ReplacedReason}) {
			t.Errorf("close reasons = %v, want [%s]", got, ReplacedReason)
		}
		s, err := r.Session("prod-eu")
		if err != nil {
			t.Fatalf("Session: %v", err)
		}
		if s != tunnel.Session(newer) {
			t.Error("the live session is not the reconnected pod's newer generation")
		}
	})

	t.Run("generation guard is scoped to one pod's slot", func(t *testing.T) {
		t.Parallel()
		r := mustNew(t, Options{FactsPollInterval: time.Hour})
		a := newFakeSessionInstance("prod-eu", 200, "pod-a")
		b := newFakeSessionInstance("prod-eu", 50, "pod-b")
		attach(t, r, a)
		attach(t, r, b)

		staleA := newFakeSessionInstance("prod-eu", 100, "pod-a")
		_, err := r.OnSession(context.Background(), staleA)
		if !errors.Is(err, ErrStaleGeneration) {
			t.Fatalf("OnSession(stale pod-a) error = %v, want ErrStaleGeneration", err)
		}

		if got := poolSize(r, "prod-eu"); got != 2 {
			t.Errorf("poolSize = %d, want 2: a rejected reconnect must not disturb the pool", got)
		}
		if got := a.closes(); len(got) != 0 {
			t.Errorf("pod-a (the live, higher-generation slot) was closed %v", got)
		}
		if got := b.closes(); len(got) != 0 {
			t.Errorf("pod-b (an unrelated sibling) was closed %v by pod-a's generation guard", got)
		}
	})

	t.Run("round robin distributes across the pool", func(t *testing.T) {
		t.Parallel()
		r := mustNew(t, Options{FactsPollInterval: time.Hour})
		pods := []*fakeSession{
			newFakeSessionInstance("prod-eu", 100, "pod-a"),
			newFakeSessionInstance("prod-eu", 100, "pod-b"),
			newFakeSessionInstance("prod-eu", 100, "pod-c"),
		}
		for _, p := range pods {
			attach(t, r, p)
		}

		counts := map[tunnel.Session]int{}
		const rounds = 3
		for range rounds * len(pods) {
			s, err := r.Session("prod-eu")
			if err != nil {
				t.Fatalf("Session: %v", err)
			}
			counts[s]++
		}
		if got := len(counts); got != len(pods) {
			t.Fatalf("Session returned %d distinct pods, want %d: not every pod got picked", got, len(pods))
		}
		for _, p := range pods {
			if got := counts[tunnel.Session(p)]; got != rounds {
				t.Errorf("pod got %d of %d calls, want an even %d-way split", got, rounds*len(pods), rounds)
			}
		}
	})

	t.Run("healthy siblings receive all queries in an even rotation", func(t *testing.T) {
		t.Parallel()
		r := mustNew(t, Options{FactsPollInterval: time.Hour})
		a := newFakeSessionInstance("prod-eu", 100, "pod-a")
		broken := newFakeSessionInstance("prod-eu", 100, "pod-b")
		c := newFakeSessionInstance("prod-eu", 100, "pod-c")
		broken.facts.Cluster.Prometheus = fleet.PrometheusInfo{
			Reachable: false, UnreachableReason: "dial tcp: refused",
		}
		for _, s := range []*fakeSession{a, broken, c} {
			attach(t, r, s)
		}
		counts := map[tunnel.Session]int{}
		for range 12 {
			s, err := r.Session("prod-eu")
			if err != nil {
				t.Fatalf("Session: %v", err)
			}
			counts[s]++
		}
		if counts[broken] != 0 || counts[a] != 6 || counts[c] != 6 {
			t.Fatalf("selection counts: healthy a=%d, degraded b=%d, healthy c=%d; want 6, 0, 6",
				counts[a], counts[broken], counts[c])
		}
		// The remaining degraded tunnel must still be usable if both healthy
		// siblings disconnect, even before their release callbacks run.
		_ = a.Close("gone")
		_ = c.Close("gone")
		s, err := r.Session("prod-eu")
		if err != nil || s != broken {
			t.Fatalf("Session with only a degraded live sibling = %v, %v; want its tunnel", s, err)
		}
		_ = broken.Close("gone")
		if _, err := r.Session("prod-eu"); !errors.Is(err, tunnel.ErrNotConnected) {
			t.Fatalf("Session with every tunnel closed = %v; want not connected", err)
		}
	})

	t.Run("a session whose poller ended but is not yet released is skipped", func(t *testing.T) {
		t.Parallel()
		r := mustNew(t, Options{FactsPollInterval: time.Hour})
		dead := newFakeSessionInstance("prod-eu", 100, "pod-a")
		live := newFakeSessionInstance("prod-eu", 100, "pod-b")
		attach(t, r, dead)
		attach(t, r, live)

		// The session ends without its release() being called yet, exactly
		// the race window a transport's own teardown can leave open.
		if err := dead.Close("gone"); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if got := poolSize(r, "prod-eu"); got != 2 {
			t.Fatalf("poolSize = %d, want 2: the dead session is still in the pool until release runs", got)
		}

		for range 5 {
			s, err := r.Session("prod-eu")
			if err != nil {
				t.Fatalf("Session: %v", err)
			}
			if s != tunnel.Session(live) {
				t.Fatal("Session returned a session whose poller has already ended")
			}
		}
	})

	t.Run("merged facts: freshest wins, LastSeen newest, ConnectedSince oldest", func(t *testing.T) {
		t.Parallel()
		clock := newTestClock()
		r := mustNew(t, Options{FactsPollInterval: time.Hour, Clock: clock.Now})

		a := newFakeSessionInstance("prod-eu", 100, "pod-a")
		a.facts.Cluster.DisplayName = "stale-name"
		attach(t, r, a)
		firstConnectedSince := clock.Now()

		clock.Advance(time.Minute)
		b := newFakeSessionInstance("prod-eu", 100, "pod-b")
		b.facts.Cluster.DisplayName = "fresh-name"
		attach(t, r, b)
		secondConnectedSince := clock.Now()

		c, ok := r.Cluster("prod-eu")
		if !ok {
			t.Fatal("Cluster not found")
		}
		if c.DisplayName != "fresh-name" {
			t.Errorf("DisplayName = %q, want the most recently refreshed pod's facts", c.DisplayName)
		}
		if !c.LastSeen.Equal(secondConnectedSince) {
			t.Errorf("LastSeen = %s, want the newest across sessions %s", c.LastSeen, secondConnectedSince)
		}
		if !c.ConnectedSince.Equal(firstConnectedSince) {
			t.Errorf("ConnectedSince = %s, want the oldest live session's %s (pod-a's restart should not "+
				"make the cluster look freshly reconnected)", c.ConnectedSince, firstConnectedSince)
		}
	})

	t.Run("degraded only when every live pod is unreachable", func(t *testing.T) {
		t.Parallel()
		r := mustNew(t, Options{FactsPollInterval: time.Hour})
		healthy := newFakeSessionInstance("prod-eu", 100, "pod-a")
		unhealthy := newFakeSessionInstance("prod-eu", 100, "pod-b")
		unhealthy.facts.Cluster.Prometheus = fleet.PrometheusInfo{
			Reachable: false, UnreachableReason: "dial tcp: refused",
		}
		attach(t, r, healthy)
		attach(t, r, unhealthy)

		c, _ := r.Cluster("prod-eu")
		if c.State != fleet.StateConnected {
			t.Errorf("state = %q, want connected: one healthy pod is enough", c.State)
		}

		bothDown := mustNew(t, Options{FactsPollInterval: time.Hour})
		x := newFakeSessionInstance("prod-eu", 100, "pod-a")
		x.facts.Cluster.Prometheus = fleet.PrometheusInfo{Reachable: false, UnreachableReason: "refused"}
		y := newFakeSessionInstance("prod-eu", 100, "pod-b")
		y.facts.Cluster.Prometheus = fleet.PrometheusInfo{Reachable: false, UnreachableReason: "timeout"}
		attach(t, bothDown, x)
		attach(t, bothDown, y)

		c2, _ := bothDown.Cluster("prod-eu")
		if c2.State != fleet.StateDegraded {
			t.Errorf("state = %q, want degraded: every live pod is unreachable", c2.State)
		}
	})

	t.Run("the grace window starts only when the last pod leaves", func(t *testing.T) {
		t.Parallel()
		clock := newTestClock()
		metrics := newCountingMetrics()
		r := mustNew(t, Options{
			FactsPollInterval: time.Hour,
			DisconnectGrace:   time.Minute,
			Clock:             clock.Now,
			Metrics:           metrics,
		})
		a := newFakeSessionInstance("prod-eu", 100, "pod-a")
		b := newFakeSessionInstance("prod-eu", 100, "pod-b")
		releaseA := attach(t, r, a)
		releaseB := attach(t, r, b)

		releaseA()

		if c, ok := r.Cluster("prod-eu"); !ok || c.State != fleet.StateConnected {
			t.Errorf("Cluster = %+v, %v; want still connected via the remaining sibling", c, ok)
		}
		if got := r.ConnectedCount(); got != 1 {
			t.Errorf("ConnectedCount = %d, want 1: a sibling is still live", got)
		}
		if got := metrics.sessions("prod-eu"); got != 1 {
			t.Errorf("SessionsPerCluster = %d, want 1 after one of two pods left", got)
		}

		clock.Advance(90 * time.Second) // past the grace window, but the cluster never entered it
		if c, ok := r.Cluster("prod-eu"); !ok || c.State != fleet.StateConnected {
			t.Errorf("Cluster = %+v, %v; a cluster with a live sibling must never be evicted by grace", c, ok)
		}

		releaseB()
		if c, ok := r.Cluster("prod-eu"); !ok || c.State != fleet.StateDisconnected {
			t.Errorf("Cluster = %+v, %v; want disconnected once the last pod leaves", c, ok)
		}
		if got := metrics.sessions("prod-eu"); got != 0 {
			t.Errorf("SessionsPerCluster = %d, want 0 once every pod has left", got)
		}

		clock.Advance(time.Minute + time.Nanosecond)
		if _, ok := r.Cluster("prod-eu"); ok {
			t.Error("entry still present past the grace window measured from the last pod's departure")
		}
	})

	t.Run("two anonymous pods never collide into one slot", func(t *testing.T) {
		t.Parallel()
		r := mustNew(t, Options{FactsPollInterval: time.Hour})
		a := newFakeSession("prod-eu", 100)
		a.ident.CertSerial = "" // neither InstanceID nor CertSerial: fully anonymous
		b := newFakeSession("prod-eu", 100)
		b.ident.CertSerial = ""

		attach(t, r, a)
		attach(t, r, b)

		if got := poolSize(r, "prod-eu"); got != 2 {
			t.Fatalf("poolSize = %d, want 2: two anonymous sessions must not share a slot", got)
		}
		if got := a.closes(); len(got) != 0 {
			t.Errorf("first anonymous session was closed %v", got)
		}
		if got := b.closes(); len(got) != 0 {
			t.Errorf("second anonymous session was closed %v", got)
		}
	})

	t.Run("a pool whose every session has ended reports not-connected, not unknown", func(t *testing.T) {
		t.Parallel()
		r := mustNew(t, Options{FactsPollInterval: time.Hour})
		a := newFakeSessionInstance("prod-eu", 100, "pod-a")
		b := newFakeSessionInstance("prod-eu", 100, "pod-b")
		attach(t, r, a)
		attach(t, r, b)

		// Both sessions end without release() running yet, so the pool still
		// has two entries but neither is usable.
		if err := a.Close("gone"); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if err := b.Close("gone"); err != nil {
			t.Fatalf("Close: %v", err)
		}

		_, err := r.Session("prod-eu")
		if !errors.Is(err, tunnel.ErrNotConnected) {
			t.Errorf("Session error = %v, want tunnel.ErrNotConnected", err)
		}
		if errors.Is(err, ErrUnknownCluster) {
			t.Errorf("Session error = %v, must not report unknown: the entry is still present", err)
		}
	})

	t.Run("Close reports each cluster's gauges once regardless of pool size", func(t *testing.T) {
		t.Parallel()
		metrics := newCountingMetrics()
		r := mustNew(t, Options{FactsPollInterval: time.Hour, Metrics: metrics})
		a := newFakeSessionInstance("prod-eu", 100, "pod-a")
		b := newFakeSessionInstance("prod-eu", 100, "pod-b")
		attach(t, r, a)
		attach(t, r, b)

		before := metrics.connectedCalls
		r.Close("hub-shutdown")

		// Two OnSession calls already contributed two SpokeConnected(true)
		// calls; Close must add exactly one more SpokeConnected(false) for
		// prod-eu, not one per session in its pool.
		if got := metrics.connectedCalls - before; got != 1 {
			t.Errorf("SpokeConnected calls made by Close = %d, want exactly 1 for the one cluster", got)
		}
		if got := metrics.sessions("prod-eu"); got != 0 {
			t.Errorf("SessionsPerCluster after Close = %d, want 0", got)
		}
		for _, s := range []*fakeSession{a, b} {
			if got := s.closes(); !cmp.Equal(got, []string{"hub-shutdown"}) {
				t.Errorf("close reasons = %v, want [hub-shutdown]", got)
			}
		}
	})
}

func TestReplacementRetainsRoutableIncumbent(t *testing.T) {
	t.Parallel()
	r := mustNew(t, Options{})
	t.Cleanup(func() { r.Close("test") })
	current := newFakeSessionInstance("prod-eu", 100, "pod-a")
	current.ident.PredecessorSerial = "old"
	attach(t, r, current)
	late := newFakeSessionInstance("prod-eu", 100, "pod-a")
	late.ident.CertSerial = "old"
	if _, err := r.OnSession(t.Context(), late); !errors.Is(err, ErrRejectedSession) {
		t.Fatalf("late predecessor admitted: %v", err)
	}
	candidate := newFakeSessionInstance("prod-eu", 101, "pod-a")
	candidate.ident.CertSerial = "next"
	candidate.describeFn = func(int, string) (tunnel.Facts, error) {
		_ = candidate.Close("lost transport during admission")
		return candidate.facts, nil
	}
	if _, err := r.OnSession(t.Context(), candidate); !errors.Is(err, tunnel.ErrSessionClosed) {
		t.Fatalf("disconnected candidate admitted: %v", err)
	}
	if got, err := r.Session("prod-eu"); err != nil || got != current || len(current.closes()) != 0 {
		t.Fatalf("lost incumbent after failed handoffs: %v, %v", got, err)
	}
}
