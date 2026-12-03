package mcpclient_test

import (
	"testing"

	"github.com/JetManiack/mcp-proxy/internal/mcpclient"
	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func testEntries() []*mcpclient.CatalogEntry {
	return []*mcpclient.CatalogEntry{
		{
			Tool:         &mcp.Tool{Name: "query_logs", Description: "Query log entries by label selector"},
			UpstreamName: "log-server",
			UpstreamID:   uuid.New(),
		},
		{
			Tool:         &mcp.Tool{Name: "query_metrics", Description: "Query time-series metrics via PromQL"},
			UpstreamName: "metrics-server",
			UpstreamID:   uuid.New(),
		},
		{
			Tool:         &mcp.Tool{Name: "search_issues", Description: "Search project issues by filter"},
			UpstreamName: "issue-tracker",
			UpstreamID:   uuid.New(),
		},
	}
}

func TestCatalogAll(t *testing.T) {
	cat := mcpclient.NewCatalog(testEntries())
	if len(cat.All()) != 3 {
		t.Fatalf("All: want 3, got %d", len(cat.All()))
	}
}

func TestCatalogSearch_Empty(t *testing.T) {
	cat := mcpclient.NewCatalog(testEntries())
	got := cat.Search("", 0)
	if len(got) != 3 {
		t.Fatalf("empty query: want 3, got %d", len(got))
	}
}

func TestCatalogSearch_SingleKeyword(t *testing.T) {
	cat := mcpclient.NewCatalog(testEntries())
	got := cat.Search("query", 0)
	if len(got) != 2 {
		t.Fatalf("'query': want 2, got %d", len(got))
	}
}

func TestCatalogSearch_MultiKeyword_OR(t *testing.T) {
	cat := mcpclient.NewCatalog(testEntries())
	// "logs metrics" matches both query_logs (via "logs") and query_metrics (via "metrics").
	got := cat.Search("logs metrics", 0)
	if len(got) != 2 {
		t.Fatalf("'logs metrics': want 2, got %d", len(got))
	}
}

func TestCatalogSearch_ByUpstreamName(t *testing.T) {
	cat := mcpclient.NewCatalog(testEntries())
	// "issue-tracker" is the upstream name, not part of tool name/description.
	got := cat.Search("issue-tracker", 0)
	if len(got) != 1 || got[0].Tool.Name != "search_issues" {
		t.Fatalf("'issue-tracker': want [search_issues], got %v", got)
	}
}

func TestCatalogSearch_CrossUpstream(t *testing.T) {
	cat := mcpclient.NewCatalog(testEntries())
	// "log-server metrics-server" spans two upstreams by upstream name.
	got := cat.Search("log-server metrics-server", 0)
	if len(got) != 2 {
		t.Fatalf("'log-server metrics-server': want 2, got %d", len(got))
	}
}

func TestCatalogSearch_CaseInsensitive(t *testing.T) {
	cat := mcpclient.NewCatalog(testEntries())
	got := cat.Search("PROMQL", 0)
	if len(got) != 1 {
		t.Fatalf("'PROMQL': want 1, got %d", len(got))
	}
}

func TestCatalogSearch_NoMatch(t *testing.T) {
	cat := mcpclient.NewCatalog(testEntries())
	got := cat.Search("kubernetes", 0)
	if len(got) != 0 {
		t.Fatalf("'kubernetes': want 0, got %d", len(got))
	}
}

func TestCatalogSearch_MaxResults(t *testing.T) {
	cat := mcpclient.NewCatalog(testEntries())
	got := cat.Search("", 2)
	if len(got) != 2 {
		t.Fatalf("maxResults=2: want 2, got %d", len(got))
	}
}

func TestCatalogSearch_EmptyCatalog(t *testing.T) {
	cat := mcpclient.NewCatalog(nil)
	got := cat.Search("anything", 0)
	if len(got) != 0 {
		t.Fatalf("empty catalog: want 0, got %d", len(got))
	}
}

func TestCatalogSearch_RankingNameBeatsDescription(t *testing.T) {
	entries := []*mcpclient.CatalogEntry{
		// "query" appears only in description
		{Tool: &mcp.Tool{Name: "search_issues", Description: "query issues by filter"}, UpstreamName: "tracker", UpstreamID: uuid.New()},
		// "query" appears in name — should rank higher
		{Tool: &mcp.Tool{Name: "query_logs", Description: "retrieve log entries"}, UpstreamName: "logs", UpstreamID: uuid.New()},
	}
	cat := mcpclient.NewCatalog(entries)
	got := cat.Search("query", 0)
	if len(got) != 2 {
		t.Fatalf("want 2 results, got %d", len(got))
	}
	if got[0].Tool.Name != "query_logs" {
		t.Errorf("name match should rank above description match; got first=%q", got[0].Tool.Name)
	}
}

func TestCatalogSearch_TokenizesUnderscore(t *testing.T) {
	entries := []*mcpclient.CatalogEntry{
		{Tool: &mcp.Tool{Name: "thanos_query_instant", Description: "PromQL instant query"}, UpstreamName: "thanos", UpstreamID: uuid.New()},
	}
	cat := mcpclient.NewCatalog(entries)
	// Each sub-token of the name should match independently.
	for _, q := range []string{"thanos", "query", "instant"} {
		got := cat.Search(q, 0)
		if len(got) != 1 {
			t.Errorf("query %q: want 1, got %d", q, len(got))
		}
	}
}

func TestNewCatalog_UniqueNamesExposedUnchanged(t *testing.T) {
	cat := mcpclient.NewCatalog(testEntries())
	for _, e := range cat.All() {
		if e.ExposedName != e.Tool.Name {
			t.Errorf("unique tool %q exposed as %q, want unchanged", e.Tool.Name, e.ExposedName)
		}
	}
}

func TestNewCatalog_CollidingNamesQualifiedForEveryUpstream(t *testing.T) {
	entries := []*mcpclient.CatalogEntry{
		{Tool: &mcp.Tool{Name: "search"}, UpstreamName: "glean", UpstreamID: uuid.New()},
		{Tool: &mcp.Tool{Name: "fetch"}, UpstreamName: "webtools", UpstreamID: uuid.New()},
		{Tool: &mcp.Tool{Name: "search"}, UpstreamName: "webtools", UpstreamID: uuid.New()},
	}
	// Same upstream for fetch and the second search.
	entries[2].UpstreamID = entries[1].UpstreamID

	mcpclient.NewCatalog(entries)

	want := []string{"glean__search", "fetch", "webtools__search"}
	for i, e := range entries {
		if e.ExposedName != want[i] {
			t.Errorf("entry %d (%s/%s): exposed as %q, want %q", i, e.UpstreamName, e.Tool.Name, e.ExposedName, want[i])
		}
		if i != 1 && e.Tool.Name != "search" {
			t.Errorf("entry %d: Tool.Name changed to %q; calls to the upstream need the original", i, e.Tool.Name)
		}
	}
}

func TestNewCatalog_QualifiedNameIsOrderIndependent(t *testing.T) {
	a := &mcpclient.CatalogEntry{Tool: &mcp.Tool{Name: "search"}, UpstreamName: "alpha", UpstreamID: uuid.New()}
	b := &mcpclient.CatalogEntry{Tool: &mcp.Tool{Name: "search"}, UpstreamName: "beta", UpstreamID: uuid.New()}
	mcpclient.NewCatalog([]*mcpclient.CatalogEntry{b, a})
	if a.ExposedName != "alpha__search" || b.ExposedName != "beta__search" {
		t.Errorf("got %q and %q, want alpha__search and beta__search", a.ExposedName, b.ExposedName)
	}
}

func TestNewCatalog_UpstreamNameSanitizedInQualifiedName(t *testing.T) {
	entries := []*mcpclient.CatalogEntry{
		{Tool: &mcp.Tool{Name: "search"}, UpstreamName: "web tools.v2", UpstreamID: uuid.New()},
		{Tool: &mcp.Tool{Name: "search"}, UpstreamName: "glean", UpstreamID: uuid.New()},
	}
	mcpclient.NewCatalog(entries)
	if got := entries[0].ExposedName; got != "web_tools_v2__search" {
		t.Errorf("exposed as %q, want web_tools_v2__search", got)
	}
}

func TestNewCatalog_QualifiedNameClashGetsUpstreamIDSuffix(t *testing.T) {
	// "a b" and "a.b" both sanitize to "a_b".
	first := &mcpclient.CatalogEntry{Tool: &mcp.Tool{Name: "search"}, UpstreamName: "a b", UpstreamID: uuid.New()}
	second := &mcpclient.CatalogEntry{Tool: &mcp.Tool{Name: "search"}, UpstreamName: "a.b", UpstreamID: uuid.New()}
	mcpclient.NewCatalog([]*mcpclient.CatalogEntry{first, second})
	if first.ExposedName == second.ExposedName {
		t.Fatalf("both exposed as %q; names must stay unique", first.ExposedName)
	}
	want := "a_b_" + second.UpstreamID.String()[:8] + "__search"
	if second.ExposedName != want {
		t.Errorf("second exposed as %q, want %q", second.ExposedName, want)
	}
}

func TestNewCatalog_QualifiedNameMatchingExistingToolGetsUpstreamIDSuffix(t *testing.T) {
	// An upstream that already provides a tool literally named "glean__search".
	literal := &mcpclient.CatalogEntry{Tool: &mcp.Tool{Name: "glean__search"}, UpstreamName: "other", UpstreamID: uuid.New()}
	g := &mcpclient.CatalogEntry{Tool: &mcp.Tool{Name: "search"}, UpstreamName: "glean", UpstreamID: uuid.New()}
	w := &mcpclient.CatalogEntry{Tool: &mcp.Tool{Name: "search"}, UpstreamName: "webtools", UpstreamID: uuid.New()}
	mcpclient.NewCatalog([]*mcpclient.CatalogEntry{literal, g, w})
	if literal.ExposedName != "glean__search" {
		t.Errorf("unique literal tool renamed to %q", literal.ExposedName)
	}
	if g.ExposedName == literal.ExposedName {
		t.Errorf("qualified name %q shadows an existing tool", g.ExposedName)
	}
}
