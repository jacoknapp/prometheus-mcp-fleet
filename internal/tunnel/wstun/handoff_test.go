// Copyright The prometheus-mcp-fleet Authors.
// SPDX-License-Identifier: Apache-2.0

package wstun

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coder/websocket"

	"github.com/jacoknapp/prometheus-mcp-fleet/internal/certproof"
	"github.com/jacoknapp/prometheus-mcp-fleet/internal/tunnel"
	"github.com/jacoknapp/prometheus-mcp-fleet/internal/tunnel/grpctun"
	"github.com/jacoknapp/prometheus-mcp-fleet/internal/tunnel/tunneltest"
)

// dialWith starts the real spoke and joins it during cleanup. The returned
// channel closes after the result so a test can assert the order of events.
func (h *harness) dialWith(t *testing.T, cfg ClientConfig, handler tunnel.Handler) <-chan error {
	t.Helper()
	cfg.URL, cfg.HTTPClient, cfg.Logger = h.wsURL(), h.http.Client(), quiet()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		defer close(done)
		done <- Dial(ctx, cfg, handler)
	}()
	t.Cleanup(func() { cancel(); <-done })
	return done
}

func receive[T any](t *testing.T, c <-chan T) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for tunnel event")
		var zero T
		return zero
	}
}

func TestRegisteredFollowsHubAdmission(t *testing.T) {
	t.Parallel()
	for _, outcome := range []string{"admitted", "refused", "lost before notification"} {
		t.Run(outcome, func(t *testing.T) {
			t.Parallel()
			inAdmission := make(chan tunnel.Session, 1)
			decision := make(chan struct{})
			hub := newHarnessServing(t, nil, func(ctx context.Context, s tunnel.Session) (func(), error) {
				inAdmission <- s
				select {
				case <-decision:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				switch outcome {
				case "refused":
					return nil, errors.New("registration refused")
				case "lost before notification":
					_ = s.Close("disconnected")
				}
				return nil, nil
			})
			connected, registered := make(chan HubInfo, 1), make(chan HubInfo, 1)
			done := hub.dialWith(t, ClientConfig{
				ClusterID: "prod", Certificate: hub.ca.issue(t, "prod"),
				OnConnected:  func(info HubInfo) { connected <- info },
				OnRegistered: func(info HubInfo) { registered <- info },
			}, &tunneltest.EchoHandler{})

			info := receive(t, connected)
			s := receive(t, inAdmission)
			if !info.RegistrationAck || info.ServerID != "hub-test-0" || !s.Identity().RegistrationAck {
				t.Fatalf("registration capability missing: hub=%+v, spoke=%+v", info, s.Identity())
			}
			select {
			case <-registered:
				t.Fatal("registration was acknowledged before admission")
			default:
			}
			close(decision)
			if outcome == "admitted" {
				if got := receive(t, registered); got != info {
					t.Errorf("registered on %+v, connected to %+v", got, info)
				}
				if _, err := s.Describe(t.Context(), ""); err != nil {
					t.Fatalf("acknowledged session cannot serve: %v", err)
				}
				return
			}
			receive(t, done)
			select {
			case <-registered:
				t.Fatal("registration callback ran on a refused or lost connection")
			default:
			}
		})
	}
}

// An older hub has no registrationAck field in its Accept and never sends
// Registered. A modern spoke that requested the callback still serves queries.
func TestLegacyHubCarriesModernSpoke(t *testing.T) {
	t.Parallel()
	hub := newHarness(t, nil)
	legacy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{Subprotocol}})
		if err != nil {
			t.Error(err)
			return
		}
		defer ws.CloseNow()
		conn := websocket.NetConn(r.Context(), ws, websocket.MessageBinary)
		id, err := hub.server.authenticate(conn, r.RemoteAddr)
		if err != nil {
			t.Error(err)
			return
		}
		id.RegistrationAck = false
		if err := writeMessage(conn, map[string]any{"accepted": true, "clusterId": id.ClusterID}); err != nil {
			t.Error(err)
			return
		}
		done := make(chan struct{})
		if err := hub.server.src.offer(r.Context(), &adoption{id: id, conn: &sessionConn{Conn: conn, done: done}}); err != nil {
			t.Error(err)
			return
		}
		<-done
	}))
	t.Cleanup(legacy.Close)
	connected, registered := make(chan HubInfo, 1), make(chan HubInfo, 1)
	dialer := &harness{http: legacy}
	done := dialer.dialWith(t, ClientConfig{
		ClusterID: "prod", Certificate: hub.ca.issue(t, "prod"),
		OnConnected:  func(info HubInfo) { connected <- info },
		OnRegistered: func(info HubInfo) { registered <- info },
	}, &tunneltest.EchoHandler{})
	if info := receive(t, connected); info.RegistrationAck {
		t.Fatal("older hub advertised support for registration notification")
	}
	s := receive(t, hub.sessions)
	if _, err := s.Describe(t.Context(), ""); err != nil {
		t.Fatalf("legacy transport could not serve a request: %v", err)
	}
	_ = s.Close("test complete")
	receive(t, done)
	select {
	case <-registered:
		t.Fatal("spoke reported registration without the negotiated RPC")
	default:
	}
}

func TestConnectedMayDeclineBeforeAdmission(t *testing.T) {
	t.Parallel()
	hub := newHarness(t, nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err := Dial(ctx, ClientConfig{
		URL: hub.wsURL(), HTTPClient: hub.http.Client(), Logger: quiet(),
		ClusterID: "prod", Certificate: hub.ca.issue(t, "prod"),
		OnConnected: func(HubInfo) { cancel() },
	}, &tunneltest.EchoHandler{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("declined connection returned %v", err)
	}
	select {
	case <-hub.sessions:
		t.Fatal("declined connection reached admission")
	default:
	}
}

func TestFullHubAdmitsOnlySignedSuccessor(t *testing.T) {
	t.Parallel()
	hub := newHarness(t, func(cfg *ServerConfig) { cfg.MaxSessions = 1 })
	old := hub.ca.issue(t, "prod")
	oldCfg := ClientConfig{Certificate: old, ClusterID: "prod", InstanceID: "pod-1"}
	hub.dialWith(t, oldCfg, &tunneltest.EchoHandler{})
	primary := receive(t, hub.sessions)
	if primary.Identity().RegistrationAck {
		t.Fatal("a spoke using the legacy handshake requested a registration notification")
	}
	ext, err := certproof.PredecessorExtension(old.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	next := hub.ca.issueWith(t, "prod", func(leaf *x509.Certificate) { leaf.ExtraExtensions = []pkix.Extension{ext} })
	next.Leaf = nil // tls.Certificate also supports callers providing just DER and key.
	cfg := ClientConfig{Certificate: next, ClusterID: "prod", InstanceID: "other-pod"}
	wrong := receive(t, hub.dialWith(t, cfg, &tunneltest.EchoHandler{}))
	var de *grpctun.DialError
	if !errors.As(wrong, &de) || de.Reason != grpctun.ReasonAuthRejected {
		t.Fatalf("signed successor for another instance returned %v", wrong)
	}

	cfg.InstanceID = oldCfg.InstanceID
	hub.dialWith(t, cfg, &tunneltest.EchoHandler{})
	successor := receive(t, hub.sessions)
	if got := successor.Identity().PredecessorSerial; got != primary.Identity().CertSerial {
		t.Fatalf("successor names predecessor %q, want %q", got, primary.Identity().CertSerial)
	}
	if got := hub.server.sessions.Load(); got != 2 {
		t.Fatalf("overlap has %d sessions, want 2", got)
	}
	third := receive(t, hub.dialWith(t, cfg, &tunneltest.EchoHandler{}))
	if !errors.As(third, &de) || de.Reason != grpctun.ReasonUpgradeRejected {
		t.Errorf("third connection returned %v", third)
	}
	if _, err := primary.Describe(t.Context(), ""); err != nil {
		t.Errorf("predecessor lost during overlap: %v", err)
	}
	_ = primary.Close("drained")
	if _, err := successor.Describe(t.Context(), ""); err != nil {
		t.Errorf("successor lost after cutover: %v", err)
	}
}

func TestCertificateExpiryStopsEstablishedStream(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t)
	cert := ca.issue(t, "prod")
	srv, err := NewServer(ServerConfig{Verify: ca.verify, Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	timers := make(chan *time.Timer, 1)
	srv.expiryTimer = func(notAfter time.Time, expire func()) *time.Timer {
		if !notAfter.Equal(cert.Leaf.NotAfter) {
			t.Errorf("scheduled deadline %v, want signed NotAfter %v", notAfter, cert.Leaf.NotAfter)
		}
		timer := certificateExpiryTimer(notAfter, expire)
		timers <- timer
		return timer
	}
	hub := serveHarness(t, ca, srv, nil)
	gate := make(chan struct{})
	h := &tunneltest.EchoHandler{Body: []byte("data"), Gate: func(*tunnel.Request) (int, <-chan struct{}) { return 0, gate }}
	hub.dialWith(t, ClientConfig{Certificate: cert, ClusterID: "prod"}, h)
	s := receive(t, hub.sessions)
	resp, err := s.Do(t.Context(), &tunnel.Request{Method: "GET", Path: "/api/v1/query", MaxResponseBytes: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	// Fire the actual cutoff timer after the stream is open. Scheduling that
	// timer against the clock is exercised separately without network I/O.
	receive(t, timers).Reset(0)
	receive(t, s.Done())
	if _, err := io.ReadAll(resp.Body); err == nil {
		t.Fatal("expiry allowed an outstanding stream to complete")
	}
	if _, err := s.Describe(t.Context(), ""); !errors.Is(err, tunnel.ErrSessionClosed) {
		t.Errorf("expired session can still serve: %v", err)
	}
}

func TestCertificateExpiryDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		expiry := time.Now().Add(12 * time.Hour)
		fired := make(chan time.Time, 2)
		fire := func() { fired <- time.Now() }
		first := certificateExpiryTimer(expiry, fire)
		defer first.Stop()
		canceled := certificateExpiryTimer(expiry, fire)
		canceled.Stop()
		time.Sleep(time.Until(expiry) - time.Nanosecond)
		synctest.Wait()
		select {
		case <-fired:
			t.Fatal("certificate cutoff fired early")
		default:
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if len(fired) != 1 {
			t.Fatalf("received %d cutoffs for one live timer", len(fired))
		}
		if when := <-fired; !when.Equal(expiry) {
			t.Errorf("cutoff fired at %v, want %v", when, expiry)
		}
	})
}
