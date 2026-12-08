// Copyright The prometheus-mcp-fleet Authors.
// SPDX-License-Identifier: Apache-2.0

package spoke

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jacoknapp/prometheus-mcp-fleet/internal/certproof"
	"github.com/jacoknapp/prometheus-mcp-fleet/internal/config"
	"github.com/jacoknapp/prometheus-mcp-fleet/internal/registry"
	"github.com/jacoknapp/prometheus-mcp-fleet/internal/tunnel"
	"github.com/jacoknapp/prometheus-mcp-fleet/internal/tunnel/wstun"
)

func TestReplacementCoverageTracksRegisteredTunnels(t *testing.T) {
	t.Parallel()
	cov := newCoverage(true)
	if cov.replacementReady("new") || cov.hasPredecessor("first", "new") {
		t.Fatal("a cold replica count was treated as full coverage")
	}
	cov.join("first", 2, "old")
	cov.join("second", 2, "old")
	cov.join("first", 2, "new")
	if !cov.hasPredecessor("first", "new") || cov.predecessorTunnels("new") != 2 {
		t.Fatal("predecessor tunnels are missing from the overlap budget")
	}
	if cov.replacementReady("new") {
		t.Fatal("handshake was mistaken for registration")
	}
	cov.register("first", "new")
	if !cov.join("first", 2, "new") {
		t.Fatal("two tunnels with the same serial on one replica must be redundant")
	}
	cov.leave("first", "new", false)
	if cov.replacementReady("new") {
		t.Fatal("retirement was allowed with the second replica still on the predecessor")
	}
	cov.join("second", 2, "new")
	cov.register("second", "new")
	if !cov.replacementReady("new") {
		t.Fatal("the registered replacements cover every replica")
	}
	cov.join("second", 2, "new")
	cov.leave("second", "new", true)
	if cov.replacementReady("new") {
		t.Fatal("coverage counted a remaining handshake after the registered tunnel closed")
	}
}

// TestRenewalKeepsQueriesServingAcrossReplicaHandoffs uses real WebSockets and
// gRPC sessions. One replica accepts the next certificate while the other
// initially refuses it. A query already using the first old tunnel still drains.
func TestRenewalKeepsQueriesServingAcrossReplicaHandoffs(t *testing.T) {
	t.Parallel()
	const clusterID = "prod-eu-1"
	clock := newStubClock()
	ca := newTestCA(t)
	old := ca.identityOver(t, clusterID, clock.Now().Add(-time.Hour), clock.Now().Add(time.Hour))
	next := ca.identityOver(t, clusterID, clock.Now(), clock.Now().Add(2*time.Hour))
	oldSerial, newSerial := old.Leaf.SerialNumber.Text(16), next.Leaf.SerialNumber.Text(16)
	attempted := make(chan struct{})
	allow := make(chan struct{})
	var attemptOnce sync.Once
	firstURL, first := newHandoffHub(t, ca, "hub-first", nil)
	secondURL, second := newHandoffHub(t, ca, "hub-second", func(serial string) error {
		if serial == newSerial {
			attemptOnce.Do(func() { close(attempted) })
			select {
			case <-allow:
			default:
				return errors.New("replacement registration temporarily unavailable")
			}
		}
		return nil
	})

	started := make(chan struct{})
	finish := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("query") == "slow" {
			close(started)
			select {
			case <-finish:
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
	}))
	t.Cleanup(upstream.Close)
	s, logs := newTestSpoke(t, clock, &config.Spoke{
		ClusterID: clusterID, HubEndpoints: []string{firstURL, secondURL},
		ReconnectMinBackoff: time.Millisecond, ReconnectMaxBackoff: 20 * time.Millisecond,
	})
	s.tunnelChanged = make(chan struct{}, 1)
	s.instanceID = "spoke-handoff-test"
	s.timing.dialStagger = time.Millisecond
	s.timing.coverageInterval = 10 * time.Millisecond
	s.prom = newPromClient(t, upstream.URL)
	s.facts = newFacts(t, s.prom)
	s.setIdentity(old)
	ctx, cancel := context.WithCancel(t.Context())
	var supervisors sync.WaitGroup
	for _, target := range s.cfg.HubEndpoints {
		supervisors.Go(func() { s.superviseEndpoint(ctx, target) })
	}
	t.Cleanup(func() { cancel(); supervisors.Wait() })
	eventually(t, "both old tunnels registered", func() bool { return s.replacementReady(oldSerial) })
	query := func(reg *registry.Registry, expression string) (string, error) {
		sess, release, err := reg.AcquireSession(clusterID)
		if err != nil {
			return "", err
		}
		defer release()
		return sess.Identity().CertSerial, handoffQuery(ctx, sess, expression)
	}
	slow := make(chan error, 1)
	go func() {
		serial, err := query(first, "slow")
		if err == nil && serial != oldSerial {
			err = fmt.Errorf("slow query began on %s; want the predecessor", serial)
		}
		slow <- err
	}()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("slow query did not start")
	}

	s.identityUnpersisted.Store(true)
	s.setIdentity(next)
	s.signalReconnect()
	eventually(t, "an unpersisted replacement to be deferred", func() bool {
		return logs.has("deferring replacement of serving tunnel")
	})
	if serial, err := query(first, "up"); err != nil || serial != oldSerial {
		t.Fatalf("unpersisted certificate displaced the serving tunnel: serial %s, error %v", serial, err)
	}
	s.identityUnpersisted.Store(false)
	s.signalReconnect()
	select {
	case <-attempted:
	case <-time.After(10 * time.Second):
		t.Fatal("rotation never attempted the second replica")
	}
	eventually(t, "first replica routing to its replacement", func() bool {
		serial, err := query(first, "up")
		return err == nil && serial == newSerial
	})
	if serial, err := query(second, "up"); err != nil || serial != oldSerial {
		t.Fatalf("second replica could not query over the predecessor: serial %s, error %v", serial, err)
	}
	if s.replacementReady(newSerial) {
		t.Fatal("retirement was allowed before both replacements registered")
	}
	close(finish)
	select {
	case err := <-slow:
		if err != nil {
			t.Fatalf("in-flight request lost during handoff: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("slow query did not drain")
	}
	close(allow)
	eventually(t, "both replacements registered", func() bool { return s.replacementReady(newSerial) })
	if serial, err := query(second, "up"); err != nil || serial != newSerial {
		t.Fatalf("second replica did not move to the replacement: serial %s, error %v", serial, err)
	}
}

func TestConfirmationWaitsForTunnelRegistration(t *testing.T) {
	t.Parallel()
	f := newRenewFixture(t)
	now := f.clock.Now()
	old := f.hub.ca.identityOver(t, "prod-eu-1", now.Add(-time.Hour), now.Add(time.Hour))
	ext, err := certproof.PredecessorExtension(old.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	next := f.hub.ca.identityOver(t, "prod-eu-1", now, now.Add(2*time.Hour), ext)
	f.spoke.cfg.HubEndpoints = []string{"ws://hub.test/tunnel"}
	if f.spoke.confirmIdentity(t.Context(), next) {
		t.Fatal("an unregistered replacement was confirmed")
	}
	f.hub.mu.Lock()
	defer f.hub.mu.Unlock()
	if f.hub.challenges != 0 {
		t.Fatal("the spoke attempted confirmation before replacement coverage")
	}
}

func TestMissingRegistrationLeavesTimeToRenewAgain(t *testing.T) {
	t.Parallel()
	f := newRenewFixture(t)
	now := f.clock.Now()
	old := f.hub.ca.identityOver(t, "prod-eu-1", now.Add(-72*time.Hour), now.Add(5*time.Hour))
	ext, err := certproof.PredecessorExtension(old.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	current := f.hub.ca.identityOver(t, "prod-eu-1", now.Add(-48*time.Hour), now.Add(6*time.Hour), ext)
	f.spoke.cfg.HubEndpoints = []string{"ws://unreachable-hub.test/tunnel"}
	f.spoke.setIdentity(current)
	t.Cleanup(f.run(t))
	eventually(t, "renewal while the serving certificate is still valid", func() bool {
		return f.spoke.currentIdentity() != current
	})
	if current.Expired(f.clock.Now()) {
		t.Fatal("renewal waited until the live certificate expired")
	}
}

func newHandoffHub(t *testing.T, ca *testCA, serverID string, gate func(string) error) (string, *registry.Registry) {
	t.Helper()
	reg, err := registry.New(registry.Options{FactsPollInterval: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	ws, err := wstun.NewServer(wstun.ServerConfig{Verify: ca.verify, Logger: quiet(), ServerID: serverID})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(ws.Handler())
	ctx, cancel := context.WithCancel(t.Context())
	serving := make(chan error, 1)
	go func() {
		serving <- ws.Listener().Serve(ctx, tunnel.SessionHandlerFunc(func(ctx context.Context, session tunnel.Session) (func(), error) {
			if gate != nil {
				if err := gate(session.Identity().CertSerial); err != nil {
					return nil, err
				}
			}
			return reg.OnSession(ctx, session)
		}))
	}()
	t.Cleanup(func() {
		cancel()
		reg.Close("test shutdown")
		shutdown, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = ws.Listener().Shutdown(shutdown)
		<-serving
		server.Close()
	})
	return "ws" + strings.TrimPrefix(server.URL, "http") + wstun.DefaultPath, reg
}

func handoffQuery(ctx context.Context, sess tunnel.Session, expression string) error {
	reply, err := sess.Do(ctx, &tunnel.Request{
		Method: http.MethodPost, Path: "/api/v1/query", Form: []byte("query=" + expression), MaxResponseBytes: 65536,
	})
	if err != nil {
		return err
	}
	defer reply.Body.Close()
	body, err := io.ReadAll(reply.Body)
	if err != nil {
		return err
	}
	if reply.StatusCode != http.StatusOK || !strings.Contains(string(body), `"status":"success"`) {
		return fmt.Errorf("unexpected query result %d: %s", reply.StatusCode, body)
	}
	return nil
}
