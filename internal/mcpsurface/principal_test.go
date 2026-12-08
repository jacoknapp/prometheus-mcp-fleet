// Copyright The prometheus-mcp-fleet Authors.
// SPDX-License-Identifier: Apache-2.0

package mcpsurface

import (
	"context"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jacoknapp/prometheus-mcp-fleet/internal/fleet"
)

// TestPrincipalOf covers every way the Extra map can fail to carry a
// principal. Each must give nil rather than panic: PrincipalOf is what stands
// between a wiring mistake and a crash in a tool handler.
func TestPrincipalOf(t *testing.T) {
	t.Parallel()
	p := testPrincipal("kid-1")
	tests := []struct {
		name  string
		extra map[string]any
		want  *fleet.Principal
	}{
		{name: "nil map", extra: nil},
		{name: "empty map", extra: map[string]any{}},
		{name: "key absent", extra: map[string]any{"other": p}},
		{name: "wrong type under the key", extra: map[string]any{PrincipalExtraKey: "not-a-principal"}},
		{name: "a value principal rather than a pointer",
			extra: map[string]any{PrincipalExtraKey: *p}},
		{name: "an explicit nil under the key",
			extra: map[string]any{PrincipalExtraKey: (*fleet.Principal)(nil)}},
		{name: "the real thing", extra: map[string]any{PrincipalExtraKey: p}, want: p},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := PrincipalOf(tc.extra); got != tc.want {
				t.Errorf("PrincipalOf = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestPrincipalExtraKeyIsNamespaced guards the key against a collision with an
// SDK or middleware key, which would let something else's value be read back
// as a principal.
func TestPrincipalExtraKeyIsNamespaced(t *testing.T) {
	t.Parallel()
	const want = "github.com/jacoknapp/prometheus-mcp-fleet/principal"
	if PrincipalExtraKey != want {
		t.Errorf("PrincipalExtraKey = %q, want %q; changing it silently drops "+
			"every principal a running hub already issued", PrincipalExtraKey, want)
	}
}

// TestVerifierWithoutPrincipalDeniesCleanly checks that a missing principal
// produces an authorization error in the tool after HTTP authentication.
func TestVerifierWithoutPrincipalDeniesCleanly(t *testing.T) {
	t.Parallel()
	s := newTestServer(t, nil) // okVerifier returns a TokenInfo with no Extra.

	var sawPrincipal *fleet.Principal
	var handlerRan bool
	AddTool(s, Tool{Name: "needs_principal", Description: "d"},
		func(_ context.Context, req *Request, _ echoIn) (echoOut, Result, error) {
			handlerRan = true
			sawPrincipal = req.Principal()
			if sawPrincipal == nil {
				return echoOut{}, ErrorResult, ProtocolError(
					CodeUnauthenticated, "this tool requires an authenticated principal")
			}
			return echoOut{Text: "ok"}, OKResult, nil
		})

	sess := connect(t, s)
	_, err := sess.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "needs_principal",
		Arguments: map[string]any{"text": "hello"},
	})
	if err == nil {
		t.Fatal("the call succeeded; the tool should have refused a nil principal")
	}
	if !handlerRan {
		t.Fatal("the handler never ran, so the HTTP layer refused the request; " +
			"the bug being pinned is that it does not")
	}
	if sawPrincipal != nil {
		t.Errorf("tool received an unexpected principal: %v", sawPrincipal)
	}
	code, ok := ErrorCode(err)
	if !ok || code != CodeUnauthenticated {
		t.Errorf("error = %v (code %d, ok %v), want a CodeUnauthenticated "+
			"protocol error", err, code, ok)
	}
}

func TestVerifierPrincipalReachesTheTool(t *testing.T) {
	t.Parallel()
	want := testPrincipal("kid-e2e")
	base := okVerifier()
	base.info.Extra = map[string]any{PrincipalExtraKey: want}
	s := newTestServer(t, func(o *Options) {
		o.Verifier = base.TokenVerifier()
	})

	AddTool(s, Tool{Name: "whoami", Description: "d"},
		func(_ context.Context, req *Request, in echoIn) (echoOut, Result, error) {
			p := req.Principal()
			if p == nil {
				return echoOut{}, ErrorResult, ProtocolError(
					CodeUnauthenticated, "no principal")
			}
			return echoOut{
				Text:      in.Text,
				Subject:   req.Token.Subject,
				Principal: p.KID,
				SawHeader: req.Header != nil,
				ToolName:  req.ToolName,
			}, OKResult, nil
		})

	sess := connect(t, s)
	res, err := sess.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "whoami",
		Arguments: map[string]any{"text": "hi"},
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if res.IsError {
		t.Fatalf("tool reported an error: %+v", res.Content)
	}
	var got echoOut
	decodeStructured(t, res, &got)
	want2 := echoOut{
		Text: "hi", Subject: "kid-1", Principal: "kid-e2e",
		SawHeader: true, ToolName: "whoami",
	}
	if diff := cmp.Diff(want2, got); diff != "" {
		t.Errorf("tool output (-want +got):\n%s", diff)
	}
}
