// Copyright The prometheus-mcp-fleet Authors.
// SPDX-License-Identifier: Apache-2.0

package hubapi

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/jacoknapp/prometheus-mcp-fleet/internal/certproof"
	"github.com/jacoknapp/prometheus-mcp-fleet/internal/store"
)

// handleConfirmRenew retires the signed predecessor only after a holder of
// the replacement key explicitly acknowledges installation.
func (s *server) handleConfirmRenew(w http.ResponseWriter, r *http.Request) {
	if !s.guard(w, r) {
		return
	}
	var req ConfirmRenewRequest
	if !s.readBody(w, r, &req) {
		return
	}
	peer := s.renewPeer(w, r, req.Nonce, req.Chain, 0)
	if peer == nil {
		return
	}
	previous, notAfter, ok := certproof.RenewalPredecessor(peer.leaf)
	if !ok {
		s.fail(w, r, CodeForbidden, "the presented certificate does not identify a renewal predecessor")
		return
	}
	id := peer.identity
	if err := certproof.Verify(peer.leaf, req.Signature, req.Nonce, certproof.ConfirmRenewProtocolVersion,
		id.ClusterID, certproof.CertificateBinding(peer.leaf.Raw)); err != nil {
		s.security(r, EventRenewalUnproven, slog.String("cluster", id.ClusterID), slog.String("serial", id.CertSerial))
		s.fail(w, r, CodeForbidden, "the signature does not confirm installation of the presented certificate")
		return
	}
	revocation, err := s.store.ConfirmRenewal(r.Context(), id.CertSerial, RevokedCert{
		Serial: previous, NotAfter: notAfter, RevokedAt: s.clock(), Reason: "renewal confirmed",
	})
	if errors.Is(err, store.ErrRevoked) {
		s.fail(w, r, CodeForbidden, "the replacement certificate has been revoked")
		return
	}
	if err != nil {
		s.failInternal(w, r, "confirm certificate renewal", err)
		return
	}
	if revocation.Superseded {
		s.security(r, EventCertRevoked, slog.String("cluster", id.ClusterID), slog.String("serial", previous),
			slog.String("replacement_serial", id.CertSerial), slog.String("reason", revocation.Reason))
	}
	s.applyRevocation(r, revocation)
	w.WriteHeader(http.StatusNoContent)
}
