package mcpserver_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/JetManiack/mcp-proxy/internal/mcpclient"
	"github.com/JetManiack/mcp-proxy/internal/mcpserver"
	"github.com/JetManiack/mcp-proxy/internal/store"
	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	s, err := store.Open(context.Background(), dsn)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// newMockUpstream creates an httptest.Server running an MCP server with one
// tool named "echo" that returns the "msg" argument as text.
func newMockUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	return newPrefixedMockUpstream(t, "")
}

// newPrefixedMockUpstream is newMockUpstream whose "echo" returns prefix+msg,
// so tests can tell which upstream answered.
func newPrefixedMockUpstream(t *testing.T, prefix string) *httptest.Server {
	t.Helper()
	srv := mcp.NewServer(&mcp.Implementation{Name: "mock", Version: "v0.1.0"}, nil)
	mcp.AddTool(srv, &mcp.Tool{Name: "echo", Description: "echoes the msg argument"},
		func(_ context.Context, _ *mcp.CallToolRequest, args struct {
			Msg string `json:"msg"`
		}) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{
				Content: []mcp.Content{&mcp.TextContent{Text: prefix + args.Msg}},
			}, nil, nil
		},
	)
	handler := mcp.NewStreamableHTTPHandler(func(_ *http.Request) *mcp.Server {
		return srv
	}, nil)
	hs := httptest.NewServer(handler)
	t.Cleanup(hs.Close)
	return hs
}

// connectProxyClient connects a go-sdk client to the proxy's MCP server handler,
// returning a ClientSession ready for tool calls.
func connectProxyClient(t *testing.T, proxyHandler http.Handler, userID uuid.UUID) *mcp.ClientSession {
	t.Helper()
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := mcpserver.WithUserID(r.Context(), userID)
		proxyHandler.ServeHTTP(w, r.WithContext(ctx))
	}))
	t.Cleanup(hs.Close)

	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "v0.1.0"}, nil)
	sess, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:             hs.URL,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("connect to proxy: %v", err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return sess
}

func TestMCPToolSearch(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	hs := newMockUpstream(t)
	up := &store.Upstream{
		Name:     "search-mock-" + uuid.New().String()[:8],
		URL:      hs.URL,
		AuthType: "none",
	}
	if err := s.CreateUpstream(ctx, up); err != nil {
		t.Fatalf("CreateUpstream: %v", err)
	}
	t.Cleanup(func() { _ = s.DeleteUpstream(ctx, up.ID) })

	pool := mcpclient.NewPool(s, make([]byte, 32), nil, nil)
	t.Cleanup(pool.Close)

	proxySrv := mcpserver.New(pool)
	sess := connectProxyClient(t, proxySrv.Handler(), uuid.Nil)

	res, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "mcp_tool_search",
		Arguments: map[string]any{"query": "echo"},
	})
	if err != nil {
		t.Fatalf("mcp_tool_search: %v", err)
	}
	if res.IsError {
		t.Fatalf("mcp_tool_search returned error: %v", res.Content)
	}
	if len(res.Content) == 0 {
		t.Fatal("mcp_tool_search: empty content")
	}
	text := res.Content[0].(*mcp.TextContent).Text

	var results []map[string]any
	if err := json.Unmarshal([]byte(text), &results); err != nil {
		t.Fatalf("unmarshal search results: %v — raw: %s", err, text)
	}
	if len(results) == 0 {
		t.Fatal("mcp_tool_search: expected at least one result, got none")
	}
	// Tools are exposed with their upstream name as prefix.
	if want := up.Name + "__echo"; results[0]["tool_name"] != want {
		t.Errorf("first result tool_name: got %q, want %q", results[0]["tool_name"], want)
	}
	if results[0]["upstream_tool_name"] != "echo" {
		t.Errorf("first result upstream_tool_name: got %q, want echo", results[0]["upstream_tool_name"])
	}
}

func TestMCPToolSearch_IncludesInputSchema(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	hs := newMockUpstream(t)
	up := &store.Upstream{
		Name:     "schema-mock-" + uuid.New().String()[:8],
		URL:      hs.URL,
		AuthType: "none",
	}
	if err := s.CreateUpstream(ctx, up); err != nil {
		t.Fatalf("CreateUpstream: %v", err)
	}
	t.Cleanup(func() { _ = s.DeleteUpstream(ctx, up.ID) })

	pool := mcpclient.NewPool(s, make([]byte, 32), nil, nil)
	t.Cleanup(pool.Close)

	proxySrv := mcpserver.New(pool)
	sess := connectProxyClient(t, proxySrv.Handler(), uuid.Nil)

	res, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "mcp_tool_search",
		Arguments: map[string]any{"query": "echo"},
	})
	if err != nil {
		t.Fatalf("mcp_tool_search: %v", err)
	}
	if res.IsError {
		t.Fatalf("mcp_tool_search returned error: %v", res.Content)
	}

	if len(res.Content) == 0 {
		t.Fatal("mcp_tool_search: empty content")
	}
	var results []map[string]json.RawMessage
	text := res.Content[0].(*mcp.TextContent).Text
	if err := json.Unmarshal([]byte(text), &results); err != nil {
		t.Fatalf("unmarshal: %v — raw: %s", err, text)
	}
	if len(results) == 0 {
		t.Fatal("expected at least one result")
	}
	raw, ok := results[0]["input_schema"]
	if !ok || len(raw) == 0 || string(raw) == "null" {
		t.Fatalf("input_schema missing or null in result: %s", text)
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatalf("input_schema is not a valid JSON object: %v", err)
	}
}

// TestNativeToolCall verifies the lazy tool activation flow:
// 1. mcp_tool_search activates an upstream tool for the session.
// 2. The tool is then callable by its native name without any wrapper.
func TestNativeToolCall(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	hs := newMockUpstream(t)
	up := &store.Upstream{
		Name:     "call-mock-" + uuid.New().String()[:8],
		URL:      hs.URL,
		AuthType: "none",
	}
	if err := s.CreateUpstream(ctx, up); err != nil {
		t.Fatalf("CreateUpstream: %v", err)
	}
	t.Cleanup(func() { _ = s.DeleteUpstream(ctx, up.ID) })

	pool := mcpclient.NewPool(s, make([]byte, 32), nil, nil)
	t.Cleanup(pool.Close)

	proxySrv := mcpserver.New(pool)
	sess := connectProxyClient(t, proxySrv.Handler(), uuid.Nil)

	// Step 1: search activates the tool natively.
	searchRes, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "mcp_tool_search",
		Arguments: map[string]any{"query": "echo"},
	})
	if err != nil {
		t.Fatalf("mcp_tool_search: %v", err)
	}
	if searchRes.IsError {
		t.Fatalf("mcp_tool_search returned error: %v", searchRes.Content)
	}

	// Step 2: call the upstream tool by its exposed name, without any wrapper.
	res, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      up.Name + "__echo",
		Arguments: map[string]any{"msg": "proxy works"},
	})
	if err != nil {
		t.Fatalf("echo (native): %v", err)
	}
	if res.IsError {
		t.Fatalf("echo (native) returned error: %v", res.Content)
	}
	text := res.Content[0].(*mcp.TextContent).Text
	if text != "proxy works" {
		t.Errorf("echo: got %q, want %q", text, "proxy works")
	}
}

// TestNativeToolCall_NameCollision verifies that two upstreams providing a
// tool with the same name are both reachable: each is exposed under its
// upstream-prefixed name, and each call reaches its own upstream. Before
// prefixing, the first activated tool took the bare name and the other was
// silently dropped.
func TestNativeToolCall_NameCollision(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	suffix := uuid.New().String()[:8]
	upA := &store.Upstream{Name: "alpha" + suffix, URL: newPrefixedMockUpstream(t, "A:").URL, AuthType: "none"}
	upB := &store.Upstream{Name: "beta" + suffix, URL: newPrefixedMockUpstream(t, "B:").URL, AuthType: "none"}
	for _, up := range []*store.Upstream{upA, upB} {
		if err := s.CreateUpstream(ctx, up); err != nil {
			t.Fatalf("CreateUpstream: %v", err)
		}
		t.Cleanup(func() { _ = s.DeleteUpstream(ctx, up.ID) })
	}

	pool := mcpclient.NewPool(s, make([]byte, 32), nil, nil)
	t.Cleanup(pool.Close)
	sess := connectProxyClient(t, mcpserver.New(pool).Handler(), uuid.Nil)

	searchRes, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "mcp_tool_search",
		Arguments: map[string]any{"query": "echo"},
	})
	if err != nil || searchRes.IsError {
		t.Fatalf("mcp_tool_search: err=%v content=%v", err, searchRes)
	}
	var found []struct {
		ToolName         string `json:"tool_name"`
		UpstreamToolName string `json:"upstream_tool_name"`
		UpstreamName     string `json:"upstream_name"`
	}
	if err := json.Unmarshal([]byte(searchRes.Content[0].(*mcp.TextContent).Text), &found); err != nil {
		t.Fatalf("decode search result: %v", err)
	}
	names := map[string]string{} // upstream name -> exposed tool name
	for _, f := range found {
		if f.UpstreamName == upA.Name || f.UpstreamName == upB.Name {
			if f.UpstreamToolName != "echo" {
				t.Errorf("%s: upstream_tool_name = %q, want echo", f.ToolName, f.UpstreamToolName)
			}
			names[f.UpstreamName] = f.ToolName
		}
	}
	wantA, wantB := upA.Name+"__echo", upB.Name+"__echo"
	if names[upA.Name] != wantA || names[upB.Name] != wantB {
		t.Fatalf("exposed names = %v, want %s and %s", names, wantA, wantB)
	}

	for name, want := range map[string]string{wantA: "A:hi", wantB: "B:hi"} {
		res, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: map[string]any{"msg": "hi"}})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if res.IsError {
			t.Fatalf("%s returned error: %v", name, res.Content)
		}
		if got := res.Content[0].(*mcp.TextContent).Text; got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}

func TestUpstreamStatus(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	hs := newMockUpstream(t)
	up := &store.Upstream{
		Name:     "status-mock-" + uuid.New().String()[:8],
		URL:      hs.URL,
		AuthType: "none",
	}
	if err := s.CreateUpstream(ctx, up); err != nil {
		t.Fatalf("CreateUpstream: %v", err)
	}
	t.Cleanup(func() { _ = s.DeleteUpstream(ctx, up.ID) })

	pool := mcpclient.NewPool(s, make([]byte, 32), nil, nil)
	t.Cleanup(pool.Close)

	proxySrv := mcpserver.New(pool)
	sess := connectProxyClient(t, proxySrv.Handler(), uuid.Nil)

	res, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "upstream_status",
		Arguments: map[string]any{},
	})
	if err != nil {
		t.Fatalf("upstream_status: %v", err)
	}
	if res.IsError {
		t.Fatalf("upstream_status returned error: %v", res.Content)
	}

	var rows []map[string]any
	text := res.Content[0].(*mcp.TextContent).Text
	if err := json.Unmarshal([]byte(text), &rows); err != nil {
		t.Fatalf("unmarshal status: %v — raw: %s", err, text)
	}

	for _, row := range rows {
		if row["upstream_id"] == up.ID.String() {
			if row["status"] != "connected" {
				t.Errorf("expected connected, got %q", row["status"])
			}
			return
		}
	}
	t.Fatalf("upstream %s not found in status output", up.ID)
}
