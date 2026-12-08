// Copyright The prometheus-mcp-fleet Authors.
// SPDX-License-Identifier: Apache-2.0

package hubapi

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/jacoknapp/prometheus-mcp-fleet/internal/certproof"
	"github.com/jacoknapp/prometheus-mcp-fleet/internal/config"
)

func (h *harness) replacement(previous spokeIdentity) spokeIdentity {
	h.t.Helper()
	req := h.renewRequestFor(previous)
	csr, key := makeCSR(h.t, csrOptions{})
	req.CSR = csr
	h.resign(&req, previous)
	resp := h.renew(req)
	var reply EnrollResponse
	if resp.StatusCode != http.StatusCreated {
		h.t.Fatalf("renewal returned %d: %s", resp.StatusCode, decode(h.t, resp, nil))
	}
	decode(h.t, resp, &reply)
	block, _ := pem.Decode([]byte(reply.Certificate))
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		h.t.Fatal(err)
	}
	return spokeIdentity{clusterID: reply.ClusterID, serial: reply.Serial, key: key,
		tlsCert: tls.Certificate{Certificate: [][]byte{leaf.Raw}, Leaf: leaf, PrivateKey: key}}
}

func (h *harness) confirmation(id spokeIdentity) ConfirmRenewRequest {
	h.t.Helper()
	nonce := h.challenge().Nonce
	return ConfirmRenewRequest{
		Chain: id.chain(), Nonce: nonce,
		Signature: signRenew(h.t, id.key, nonce, certproof.ConfirmRenewProtocolVersion, id.clusterID,
			certproof.CertificateBinding(id.tlsCert.Leaf.Raw)),
	}
}

func (h *harness) checkConfirmation(body any, status int) {
	h.t.Helper()
	resp := h.do(h.public, http.MethodPost, "/renew/confirm", "", body)
	raw := decode(h.t, resp, nil)
	if resp.StatusCode != status {
		h.t.Fatalf("confirmation returned %d, want %d: %s", resp.StatusCode, status, raw)
	}
}

func TestConfirmRenewalRetiresPredecessor(t *testing.T) {
	t.Parallel()
	for _, expired := range []bool{false, true} {
		name := "valid predecessor"
		if expired {
			name = "expired predecessor inside renewal grace"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sessions := newFakeSessions()
			order := make(chan string, 4)
			sessions.onRetire = func() { order <- "retire" }
			h := newHarness(t, func(o *Options) {
				o.RenewGrace = 24 * time.Hour
				o.Sessions = sessions
				o.OnCertRevoked = func(record RevokedCert) RevokedCert {
					if !record.Superseded {
						t.Errorf("replacement confirmation published hard revocation: %+v", record)
					}
					order <- record.Serial
					return record
				}
			})
			previous := h.issueSpoke("test-cluster")
			if expired {
				h.clock.advance(previous.tlsCert.Leaf.NotAfter.Sub(h.clock.Now()) + time.Hour)
			}
			newID := h.replacement(previous)
			sessions.hold(previous.serial, "test-cluster")
			sessions.hold(newID.serial, "test-cluster")
			// Losing the issued response leaves the prior credential renewable.
			resp := h.renew(h.renewRequestFor(previous))
			if resp.StatusCode != http.StatusCreated {
				t.Fatalf("predecessor before confirmation: %d", resp.StatusCode)
			}
			decode(t, resp, nil)
			serial, expiry, ok := certproof.RenewalPredecessor(newID.tlsCert.Leaf)
			if !ok || serial != previous.serial || !expiry.Equal(previous.tlsCert.Leaf.NotAfter) {
				t.Fatalf("signed predecessor = (%s, %s, %v)", serial, expiry, ok)
			}
			req := h.confirmation(newID)
			h.store.mu.Lock()
			h.store.errRevokeCert = errors.New("write unavailable")
			h.store.mu.Unlock()
			h.checkConfirmation(req, http.StatusInternalServerError)
			if len(order) != 0 {
				t.Fatal("a failed write reached the session registry")
			}
			h.store.mu.Lock()
			h.store.errRevokeCert = nil
			h.store.mu.Unlock()
			for range 2 {
				h.checkConfirmation(req, http.StatusNoContent)
				if len(order) != 2 {
					t.Fatalf("confirmation triggered %d local callbacks, want cache update and retirement", len(order))
				}
				if got, next := <-order, <-order; got != previous.serial || next != "retire" {
					t.Fatalf("local revocation ordering = %s then %s", got, next)
				}
			}
			sessions.mu.Lock()
			draining, replacementRoutable := len(sessions.draining), sessions.revoked[newID.serial]
			sessions.mu.Unlock()
			if draining != 1 || replacementRoutable != "test-cluster" {
				t.Fatalf("draining sessions = %d, replacement cluster = %q", draining, replacementRoutable)
			}
			if got := h.metrics.securityEvents(EventSessionRetired); got != 1 {
				t.Fatalf("retirement audit events = %d, want 1", got)
			}
			entries, err := h.store.ListRevokedCerts(t.Context())
			if err != nil || len(entries) != 1 || entries[0].Serial != previous.serial ||
				!entries[0].NotAfter.Equal(expiry) || !entries[0].Superseded {
				t.Fatalf("stored revocation = %+v, %v", entries, err)
			}
			resp = h.renew(h.renewRequestFor(previous))
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("retired certificate renewed: status %d", resp.StatusCode)
			}
			decode(t, resp, nil)
			_ = h.replacement(newID)
		})
	}
}

func TestConfirmationPreservesOperatorRevocation(t *testing.T) {
	t.Parallel()
	sessions := newFakeSessions()
	sessions.onRetire = func() { t.Error("operator-revoked session allowed to drain") }
	h := newHarness(t, func(o *Options) { o.Sessions = sessions })
	previous := h.issueSpoke("test-cluster")
	newID := h.replacement(previous)
	revocation := RevokedCert{
		Serial: previous.serial, Reason: "key compromised",
		RevokedAt: h.clock.Now(), NotAfter: previous.tlsCert.Leaf.NotAfter,
	}
	if err := h.store.RevokeCert(t.Context(), revocation); err != nil {
		t.Fatal(err)
	}

	h.checkConfirmation(h.confirmation(newID), http.StatusNoContent)
	entries, err := h.store.ListRevokedCerts(t.Context())
	if err != nil || len(entries) != 1 || entries[0] != revocation {
		t.Fatalf("stored revocation = %+v, %v", entries, err)
	}
	if closed := sessions.calls(); len(closed) != 1 || len(closed[0]) != 1 || closed[0][0] != previous.serial {
		t.Fatalf("hard closure targeted %v", closed)
	}
}

func TestConfirmRenewalRequiresValidReplacementAndProof(t *testing.T) {
	t.Parallel()
	h := newHarness(t, func(o *Options) { o.RenewGrace = 24 * time.Hour })
	old := h.issueSpoke("prod")
	fresh := h.replacement(old)
	h.checkConfirmation(h.confirmation(old), http.StatusForbidden)
	req := h.confirmation(fresh)
	h.checkConfirmation(map[string]string{"previousSerial": old.serial}, http.StatusBadRequest)
	h.setDraining(true)
	h.checkConfirmation(req, http.StatusServiceUnavailable)
	h.setDraining(false)
	req.Signature = signRenew(t, fresh.key, req.Nonce, certproof.RenewProtocolVersion, fresh.clusterID,
		certproof.CertificateBinding(fresh.tlsCert.Leaf.Raw))
	h.checkConfirmation(req, http.StatusForbidden)
	req.Signature = signRenew(t, old.key, req.Nonce, certproof.ConfirmRenewProtocolVersion, fresh.clusterID,
		certproof.CertificateBinding(fresh.tlsCert.Leaf.Raw))
	h.checkConfirmation(req, http.StatusForbidden)
	req.Signature = signRenew(t, fresh.key, req.Nonce, certproof.ConfirmRenewProtocolVersion, fresh.clusterID,
		certproof.CertificateBinding(old.tlsCert.Leaf.Raw))
	h.checkConfirmation(req, http.StatusForbidden)
	req = h.confirmation(fresh)
	// Alter the embedded predecessor while leaving the issuer signature alone.
	der := bytes.Clone(fresh.tlsCert.Leaf.Raw)
	pos := bytes.Index(der, old.tlsCert.Leaf.SerialNumber.Bytes())
	if pos < 0 {
		t.Fatal("signed predecessor missing")
	}
	der[pos] ^= 1
	req.Chain = [][]byte{der}
	h.checkConfirmation(req, http.StatusForbidden)
	req = h.confirmation(fresh)
	h.clock.advance(RenewChallengeTTL + time.Second)
	h.checkConfirmation(req, http.StatusUnauthorized)
	if err := h.store.RevokeCert(t.Context(), RevokedCert{Serial: fresh.serial, NotAfter: fresh.tlsCert.Leaf.NotAfter}); err != nil {
		t.Fatal(err)
	}
	h.checkConfirmation(h.confirmation(fresh), http.StatusForbidden)
	another := h.replacement(old)
	h.clock.advance(another.tlsCert.Leaf.NotAfter.Sub(h.clock.Now()) + time.Second)
	h.checkConfirmation(h.confirmation(another), http.StatusForbidden)
	entries, err := h.store.ListRevokedCerts(t.Context())
	if err != nil || len(entries) != 1 || entries[0].Serial != fresh.serial {
		t.Fatalf("unexpected revocation after refused confirmations: %+v, %v", entries, err)
	}
}

func TestDefaultSpokeExpiryAndRenewalGrace(t *testing.T) {
	t.Parallel()
	defaults, err := config.LoadHub(nil, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, func(o *Options) { o.RenewGrace = defaults.RenewGrace })
	issuedAt := h.clock.Now()
	old := h.issueSpoke("prod")
	const day = 24 * time.Hour
	if !old.tlsCert.Leaf.NotAfter.Equal(issuedAt.Add(7*day)) || defaults.SpokeCertTTL != 7*day || defaults.RenewGrace != day {
		t.Fatalf("default expiry/grace = %s, %s, %s", old.tlsCert.Leaf.NotAfter, defaults.SpokeCertTTL, defaults.RenewGrace)
	}
	h.clock.advance(7*day + time.Second)
	if _, err := h.ca.VerifyChain([]*x509.Certificate{old.tlsCert.Leaf}); err == nil {
		t.Fatal("tunnel chain verifier accepted an expired identity")
	}
	h.clock.advance(23*time.Hour - time.Second)
	_ = h.replacement(old)
	h.clock.advance(time.Hour)
	_ = h.replacement(old) // The exact renewal grace boundary is inclusive.
	h.clock.advance(time.Second)
	resp := h.renew(h.renewRequestFor(old))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("old identity at eight days and one second: %d", resp.StatusCode)
	}
}
