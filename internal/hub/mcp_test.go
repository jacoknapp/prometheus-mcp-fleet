// Copyright The prometheus-mcp-fleet Authors.
// SPDX-License-Identifier: Apache-2.0

package hub

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jacoknapp/prometheus-mcp-fleet/internal/fleet"
	"github.com/jacoknapp/prometheus-mcp-fleet/internal/hubapi"
	"github.com/jacoknapp/prometheus-mcp-fleet/internal/mcptools"
	"github.com/jacoknapp/prometheus-mcp-fleet/internal/token"
	"github.com/jacoknapp/prometheus-mcp-fleet/internal/tunnel"
	"github.com/jacoknapp/prometheus-mcp-fleet/internal/tunnel/memtun"
	"github.com/jacoknapp/prometheus-mcp-fleet/internal/tunnel/tunneltest"
)

// bearer adds an Authorization header to every request, which is how an MCP
// client presents an agent key.
type bearer struct{ token string }

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	clone.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(clone)
}

func TestBuildMCPExposesTheToolSurfaceAndSaysWhatItRegistered(t *testing.T) {
	t.Parallel()

	h, sink := newWiredHub(t, newHubConfig(t))

	names := h.mcp.ToolNames()
	for _, want := range []string{"list_clusters", "describe_cluster", "query"} {
		if !slices.Contains(names, want) {
			t.Fatalf("tool %q is missing from %v", want, names)
		}
	}
	rec := sink.mustFind(t, "mcp surface ready")
	if got, want := rec["tools"], float64(len(names)); got != want {
		t.Fatalf("logged tools = %v, want %v", got, want)
	}
	if len(h.mcp.ResourceURIs()) == 0 || len(h.mcp.PromptNames()) == 0 {
		t.Fatalf("resources=%d prompts=%d, want both registered",
			len(h.mcp.ResourceURIs()), len(h.mcp.PromptNames()))
	}
}

func TestMCPHandlerReflectsWhetherASurfaceWasBuilt(t *testing.T) {
	t.Parallel()

	h, _ := newWiredHub(t, newHubConfig(t))
	if h.mcpHandler() == nil {
		t.Fatal("a built surface produced no handler")
	}
	h.mcp = nil
	if h.mcpHandler() != nil {
		t.Fatal("a hub with no surface produced a handler")
	}
}

func TestBuildMCPRefusesMissingToolDependencies(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		drop func(*hub)
	}{
		{name: "prometheus proxy", drop: func(h *hub) { h.proxy = nil }},
		{name: "cluster registry", drop: func(h *hub) { h.registry = nil }},
		{name: "credential verifier", drop: func(h *hub) { h.verifier = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h, _ := newWiredHub(t, newHubConfig(t))
			tc.drop(h)
			if _, err := h.buildMCP(); err == nil || !strings.Contains(err.Error(), "build") {
				t.Fatalf("buildMCP = %v, want a tool dependency error", err)
			}
		})
	}
}

func TestMCPAuthenticatesToolCallsOnce(t *testing.T) {
	t.Parallel()

	h, _ := newTestHub(t, newHubConfig(t))
	state := &faultyStore{Store: h.store}
	h.store = state
	if err := h.buildRequestPath(); err != nil {
		t.Fatalf("buildRequestPath: %v", err)
	}
	t.Cleanup(h.verifier.Close)
	h.tunnel = mustTunnelServer(t, h)
	srv := mustStartPublic(t, h)

	raw := mintScopedAgentKey(t, h)
	client := mcp.NewClient(&mcp.Implementation{Name: "hub-test", Version: "0"}, nil)
	sess, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint:   "http://" + srv.Addr() + "/mcp",
		HTTPClient: &http.Client{Transport: bearer{token: raw}},
		MaxRetries: -1,
	}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = sess.Close() })

	params := &mcp.CallToolParams{
		Name:      "list_clusters",
		Arguments: map[string]any{},
	}
	wantOneEpochRead := func(name string, before int) {
		t.Helper()
		after, _ := state.calls()
		if after-before != 1 {
			t.Fatalf("%s: credential epoch reads = %d, want 1", name, after-before)
		}
	}
	for _, name := range []string{"first tool call", "repeat tool call"} {
		before, _ := state.calls()
		res, err := sess.CallTool(t.Context(), params)
		wantOneEpochRead(name, before)
		if err != nil {
			t.Fatalf("%s: list_clusters: %v", name, err)
		}
		if res.IsError {
			t.Fatalf("%s: list_clusters returned a tool error: %+v", name, res.Content)
		}
	}

	// The SDK client closes its connection after a 401. Send independent
	// requests to exercise both failures on the same listener and cache.
	wantDenied := func(name string) {
		t.Helper()
		before, _ := state.calls()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+srv.Addr()+"/mcp",
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_clusters","arguments":{}}}`))
		if err != nil {
			t.Fatalf("%s: build request: %v", name, err)
		}
		req.Header.Set("Authorization", "Bearer "+raw)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s: POST /mcp: %v", name, err)
		}
		defer func() { _ = resp.Body.Close() }()
		_, _ = io.Copy(io.Discard, resp.Body)
		wantOneEpochRead(name, before)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: POST /mcp returned %d, want 401", name, resp.StatusCode)
		}
	}

	state.failEpoch(errors.New("epoch unavailable"))
	wantDenied("epoch unavailable")
	state.failEpoch(nil)

	_, kid, _, err := token.Parse(raw)
	if err != nil {
		t.Fatalf("parse minted credential: %v", err)
	}
	if err := state.RevokeKey(t.Context(), kid, "test revocation", time.Now()); err != nil {
		t.Fatalf("revoke credential: %v", err)
	}
	wantDenied("revoked key")
}

func TestMCPInventoryAdmissionFollowsLocalSessions(t *testing.T) {
	t.Parallel()

	cfg := newHubConfig(t, "--expected-clusters", "west,east")
	h, _ := newWiredHub(t, cfg)
	h.tunnel = mustTunnelServer(t, h)
	srv := mustStartPublic(t, h)
	client := mcp.NewClient(&mcp.Implementation{Name: "hub-test", Version: "0"}, nil)
	sess, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint:   "http://" + srv.Addr() + "/mcp",
		HTTPClient: &http.Client{Transport: bearer{token: mintScopedAgentKey(t, h)}},
		MaxRetries: -1,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sess.Close() })

	attach := func(id string) func() {
		t.Helper()
		upstream := &tunneltest.EchoHandler{
			Body:  []byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`),
			Facts: fleet.Cluster{Labels: map[string]string{"env": "prod"}, Prometheus: fleet.PrometheusInfo{Reachable: true}},
		}
		s := memtun.Pair(tunnel.Identity{ClusterID: id, CertSerial: id}, 1, upstream)
		release, err := h.registry.OnSession(t.Context(), s)
		if err != nil {
			t.Fatal(err)
		}
		return release
	}
	check := func(ready bool) {
		t.Helper()
		result, err := sess.CallTool(t.Context(), &mcp.CallToolParams{Name: "fanout_query",
			Arguments: map[string]any{"query": "up", "labelSelector": map[string]string{"env": "prod"}}})
		if err != nil {
			t.Fatal(err)
		}
		var out mcptools.FanoutQueryOut
		content := result.Content[0].(*mcp.TextContent)
		if err := json.Unmarshal([]byte(content.Text), &out); err != nil {
			t.Fatal(err)
		}
		if ready {
			if result.IsError || !out.Coverage.Complete || out.Coverage.OK != 2 {
				t.Fatalf("expected both clusters: %s", content.Text)
			}
		} else if !result.IsError || out.Error == nil || out.Error.Code != mcptools.CodeInventoryNotReady {
			t.Fatalf("expected inventory error: %s", content.Text)
		}
	}
	t.Cleanup(attach("west"))
	check(false)
	releaseEast := attach("east")
	check(true)
	releaseEast()
	check(false)
}

func TestTheMCPEndpointRefusesACallWithNoCredential(t *testing.T) {
	t.Parallel()

	cfg := newHubConfig(t, "--public-url", "http://hub.example.test/mcp")
	h, _ := newWiredHub(t, cfg)
	h.tunnel = mustTunnelServer(t, h)
	srv := mustStartPublic(t, h)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
		"http://"+srv.Addr()+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /mcp: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("POST /mcp = %d, want 401", resp.StatusCode)
	}
	// The challenge has to point at the document the public mux actually
	// serves, or a client discovers a 404 instead of an authorization server.
	challenge := resp.Header.Get("WWW-Authenticate")
	if !strings.Contains(challenge, "http://hub.example.test"+hubapi.PRMPath) {
		t.Fatalf("WWW-Authenticate = %q, want it to name %q",
			challenge, "http://hub.example.test"+hubapi.PRMPath)
	}
}

func TestTheMCPEndpointRefusesAnAdminCredential(t *testing.T) {
	t.Parallel()

	h, _ := newWiredHub(t, newHubConfig(t))
	h.tunnel = mustTunnelServer(t, h)
	srv := mustStartPublic(t, h)

	// Offering an admin key at the agent endpoint must be a rejection rather
	// than a silent promotion to elevated rights.
	admin := mintKey(t, h, fleet.ClassAdmin, nil)
	client := mcp.NewClient(&mcp.Implementation{Name: "hub-test", Version: "0"}, nil)
	_, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint:   "http://" + srv.Addr() + "/mcp",
		HTTPClient: &http.Client{Transport: bearer{token: admin}},
		MaxRetries: -1,
	}, nil)
	if err == nil {
		t.Fatal("an admin credential was accepted at the agent endpoint")
	}
}

// mintScopedAgentKey stores an agent credential permitted to call every tool.
func mintScopedAgentKey(t *testing.T, h *hub) string {
	t.Helper()
	return mintKey(t, h, fleet.ClassAgent, &fleet.Scope{
		Clusters: fleet.ClusterScope{Allow: []string{"*"}},
		Tools:    fleet.ToolScope{Allow: []string{"*"}},
	})
}
