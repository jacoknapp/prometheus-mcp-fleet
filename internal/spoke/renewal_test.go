// Copyright The prometheus-mcp-fleet Authors.
// SPDX-License-Identifier: Apache-2.0

package spoke

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jacoknapp/prometheus-mcp-fleet/internal/certproof"
	"github.com/jacoknapp/prometheus-mcp-fleet/internal/kube"
)

func TestConfirmRenewalFailures(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(*testing.T, *enroller, *fakeHub, *Identity)
		want string
	}{
		{"key cannot sign", func(_ *testing.T, _ *enroller, _ *fakeHub, id *Identity) {
			id.Certificate.PrivateKey = "not a signer"
		}, "cannot sign a confirmation"},
		{"trust material unavailable", func(t *testing.T, e *enroller, _ *fakeHub, _ *Identity) {
			e.apiURL = "https://hub.test"
			e.caFile = filepath.Join(t.TempDir(), "missing.pem")
		}, "missing.pem"},
		{"challenge refused", func(_ *testing.T, _ *enroller, hub *fakeHub, _ *Identity) {
			hub.challengeStatus = http.StatusServiceUnavailable
		}, "/renew/challenge 503"},
		{"signer refused", func(_ *testing.T, _ *enroller, _ *fakeHub, id *Identity) {
			id.Certificate.PrivateKey = refusingSigner{pub: id.Leaf.PublicKey, err: errors.New("refused")}
		}, "sign renewal confirmation"},
		{"legacy hub", func(_ *testing.T, _ *enroller, _ *fakeHub, _ *Identity) {}, "404"},
		{"interrupted POST", func(t *testing.T, e *enroller, hub *fakeHub, _ *Identity) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					panic(http.ErrAbortHandler)
				}
				hub.challenge(w, r)
			}))
			t.Cleanup(server.Close)
			e.apiURL = server.URL
		}, "post /renew/confirm"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e, hub := newEnroller(t)
			id := hub.ca.newIdentity(t, "prod-eu-1")
			tc.edit(t, e, hub, id)
			errContains(t, e.confirmRenewal(t.Context(), id), tc.want)
		})
	}
}

func TestRenewalConfirmsOnlyAfterRecoveredWrite(t *testing.T) {
	t.Parallel()
	f := newRenewFixture(t)
	now := f.clock.Now()
	old := f.hub.ca.identityOver(t, "prod-eu-1", now.Add(-48*time.Hour), now.Add(5*24*time.Hour))
	ext, err := certproof.PredecessorExtension(old.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	// The pending certificate is already due by the simulated clock. Failure
	// to confirm it must prevent a second rotation while the leaf is live.
	replacement := f.hub.ca.identityOver(t, "prod-eu-1", now.Add(-25*time.Hour), now.Add(6*24*time.Hour), ext)
	f.spoke.setIdentity(replacement)
	f.spoke.identityUnpersisted.Store(true)
	f.store.saveErr = errors.New("Secret write unavailable")
	var attempts atomic.Int32
	var allowConfirmation atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("GET /renew/challenge", f.hub.challenge)
	mux.HandleFunc("POST /renew/confirm", func(w http.ResponseWriter, r *http.Request) {
		var req confirmRenewRequest
		if err := strictDecode(r.Body, &req); err != nil || len(req.Chain) != 1 || !bytes.Equal(req.Chain[0], replacement.Leaf.Raw) {
			t.Error("confirmation did not carry the exact replacement certificate")
			http.Error(w, "bad certificate", http.StatusBadRequest)
			return
		}
		if err := certproof.Verify(replacement.Leaf, req.Signature, req.Nonce, certproof.ConfirmRenewProtocolVersion,
			"prod-eu-1", certproof.CertificateBinding(replacement.Leaf.Raw)); err != nil {
			t.Errorf("invalid confirmation proof: %v", err)
		}
		_, cert, _, err := f.store.Load(r.Context())
		if err != nil || !bytes.Equal(cert, replacement.CertPEM) {
			t.Error("old certificate retired before storing its replacement")
		}
		attempts.Add(1)
		if !allowConfirmation.Load() {
			http.Error(w, "try again", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /renew", func(w http.ResponseWriter, r *http.Request) {
		if !allowConfirmation.Load() {
			t.Error("next renewal attempted with an outstanding confirmation")
		}
		f.hub.renew(w, r)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	f.spoke.enroller.apiURL = server.URL
	t.Cleanup(f.run(t))
	eventually(t, "identity save to fail", func() bool {
		_, saves := f.store.counts()
		return saves > 0
	})
	if got := attempts.Load(); got != 0 {
		t.Fatalf("confirmation attempts before save = %d", got)
	}
	f.store.mu.Lock()
	f.store.saveErr = nil
	f.store.mu.Unlock()
	eventually(t, "retryable confirmation", func() bool { return attempts.Load() > 1 })
	allowConfirmation.Store(true)
	eventually(t, "the confirmation to finish", func() bool { return f.logs.has("confirmed certificate rotation") })
}

func TestSecretRenewalRejectsASecondReplacement(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t)
	now := time.Now()
	old := ca.identityOver(t, "prod-eu-1", now.Add(-24*time.Hour), now.Add(6*24*time.Hour))
	ext, err := certproof.PredecessorExtension(old.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	winner := ca.identityOver(t, "prod-eu-1", now, now.Add(7*24*time.Hour), ext)
	loser := ca.identityOver(t, "prod-eu-1", now, now.Add(7*24*time.Hour), ext)
	api, client := newFakeAPIServer(t)
	store := &secretIdentityStore{client: client, name: "pmf-spoke-identity"}
	api.seed(store.name, map[string][]byte{keyClientCert: old.CertPEM})
	for range 2 {
		if err := store.Save(t.Context(), winner.KeyPEM, winner.CertPEM, winner.CABundle); err != nil {
			t.Fatalf("persist and retry winning replacement: %v", err)
		}
	}
	if err := store.Save(t.Context(), loser.KeyPEM, loser.CertPEM, loser.CABundle); !errors.Is(err, kube.ErrConflict) {
		t.Fatalf("replace winning certificate with sibling = %v, want conflict", err)
	}
	_, persisted, _, err := store.Load(t.Context())
	if err != nil || !bytes.Equal(winner.CertPEM, persisted) {
		t.Fatalf("persistent certificate changed: %v", err)
	}
	f := newRenewFixture(t)
	f.spoke.setIdentity(loser)
	f.spoke.identityUnpersisted.Store(true)
	f.spoke.store = store
	if adopted := f.spoke.adoptStoredIdentity(t.Context()); adopted == nil || !bytes.Equal(winner.CertPEM, adopted.CertPEM) {
		t.Fatal("spoke could not adopt the competing certificate for the same renewal")
	}
	unrelated := ca.identityOver(t, "prod-eu-1", now.Add(-time.Minute), now.Add(6*24*time.Hour))
	f.spoke.store = &stubStore{key: unrelated.KeyPEM, cert: unrelated.CertPEM, ca: unrelated.CABundle}
	if adopted := f.spoke.adoptStoredIdentity(t.Context()); adopted != nil {
		t.Fatal("adopted an older certificate unrelated to the renewal")
	}
}
