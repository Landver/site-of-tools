// Package tests: black-box tests for site package.
package tests

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/labstack/echo/v5"

	"github.com/Landver/site-of-tools/platform"
	"github.com/Landver/site-of-tools/shared"
	"github.com/Landver/site-of-tools/site"
)

func newTestApp(t *testing.T) *echo.Echo {
	t.Helper()
	r := platform.NewRenderer(false, nil,
		platform.TemplateSource{Embed: shared.Templates, DevDir: "shared/templates"},
		platform.TemplateSource{Embed: site.Templates, DevDir: "site/templates"},
	)
	e := echo.New()
	e.Renderer = r
	cfg := platform.Config{Env: "prod", BaseDomain: "corpberry.com", ListenAddr: ":8080"}
	if _, err := site.Register(e, cfg, testPostsFS()); err != nil {
		t.Fatalf("Register: %v", err)
	}
	return e
}

func get(app *echo.Echo, path, accept string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Accept", accept)
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	return rec
}

func TestHomeHTML(t *testing.T) {
	rec := get(newTestApp(t), "/", "text/html")
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "<html") {
		t.Error("home should be a full HTML page")
	}
	if !strings.Contains(body, "ip.corpberry.com") {
		t.Errorf("home should link to the ip tool, got:\n%s", body)
	}
}

func TestHomeOmitsIP2LocationCredit(t *testing.T) {
	// Apex uses no IP2Location or blocklist data, so neither credit may appear here.
	body := get(newTestApp(t), "/", "text/html").Body.String()
	if strings.Contains(body, "lite.ip2location.com") || strings.Contains(body, "IP2Location LITE database") {
		t.Errorf("apex must not show the IP2Location credit (it uses no such data), got:\n%s", body)
	}
	if strings.Contains(body, "Spamhaus") {
		t.Errorf("apex must not show the Spamhaus credit (it uses no such data), got:\n%s", body)
	}
}

func TestHomeJSON(t *testing.T) {
	rec := get(newTestApp(t), "/", "application/json")
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Errorf("content-type = %q, want application/json", ct)
	}
	if !strings.Contains(rec.Body.String(), "IP Tools") {
		t.Errorf("json should list the tool, got:\n%s", rec.Body.String())
	}
}

func TestToolsAlphabetical(t *testing.T) {
	// Render order is A→Z, case-insensitive ("Bot check" vs "IP Tools"), in the grid and the sidebar alike.
	var tools, sections []string
	for _, tool := range site.Tools(platform.Config{Env: "prod", BaseDomain: "corpberry.com"}) {
		tools = append(tools, tool.Name)
	}
	for _, s := range platform.Catalog() {
		sections = append(sections, s.Name)
	}
	for name, got := range map[string][]string{"site.Tools": tools, "platform.Catalog": sections} {
		want := slices.Clone(got)
		slices.SortFunc(want, func(a, b string) int {
			return strings.Compare(strings.ToLower(a), strings.ToLower(b))
		})
		if !slices.Equal(got, want) {
			t.Errorf("%s order = %q, want A→Z %q", name, got, want)
		}
	}
}

func TestToolsListTheMCPServer(t *testing.T) {
	tools := site.Tools(platform.Config{Env: "prod", BaseDomain: "corpberry.com"})
	i := slices.IndexFunc(tools, func(tl platform.Tool) bool { return tl.Name == "MCP server" })
	if i < 0 || tools[i].URL != "https://mcp.corpberry.com" {
		t.Errorf("site.Tools = %v, want an MCP server entry at https://mcp.corpberry.com", tools)
	}
}

func TestHomeOGTags(t *testing.T) {
	body := get(newTestApp(t), "/", "text/html").Body.String()
	for _, want := range []string{
		`<meta property="og:type" content="website">`,
		`<meta property="og:site_name" content="corpberry.com">`,
		`<meta property="og:title" content="Stas — corpberry.com">`,
		`<meta property="og:image" content="https://corpberry.com/static/img/og-cover.png">`,
		`<meta name="twitter:card" content="summary_large_image">`,
		`content="Open-source web tools by Stas`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("home <head> missing %q", want)
		}
	}
}

func TestBlogPostOGImage(t *testing.T) {
	app := newTestApp(t)
	// Frontmatter image as site path → expanded to absolute og:image + twitter:image.
	body := get(app, "/blog/third-post", "text/html").Body.String()
	for _, want := range []string{
		`<meta property="og:image" content="https://corpberry.com/static/img/post-card.png">`,
		`<meta name="twitter:image" content="https://corpberry.com/static/img/post-card.png">`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("post <head> missing %q", want)
		}
	}
	// Absolute frontmatter image passes through untouched.
	body = get(app, "/blog/first-post", "text/html").Body.String()
	if !strings.Contains(body, `<meta property="og:image" content="https://example.com/first-card.png">`) {
		t.Errorf("absolute image should pass through, got:\n%s", body)
	}
	// Blog index sets no image → default cover.
	body = get(app, "/blog", "text/html").Body.String()
	if !strings.Contains(body, `<meta property="og:image" content="https://corpberry.com/static/img/og-cover.png">`) {
		t.Errorf("index should keep default cover, got:\n%s", body)
	}
}

func TestThemeScriptCookieSharedDarkDefault(t *testing.T) {
	body := get(newTestApp(t), "/", "text/html").Body.String()
	// Neither per-origin storage nor the OS preference may decide the theme.
	for _, gone := range []string{"localStorage", "matchMedia", "prefers-color-scheme"} {
		if strings.Contains(body, gone) {
			t.Errorf("theme script must not reference %q anymore", gone)
		}
	}
	// Validated cookie read, dark by default, written on the parent Domain so subdomains share it.
	for _, want := range []string{
		`readTheme() || "dark"`,       // no cookie → dark
		`theme=(dark|light)`,          // cookie read validates value
		`scale=(comfortable|compact)`, // scale cookie validation
		`"; Domain="`,                 // parent-domain scope
		"window.toggleTheme",          // header button hook preserved
		"window.toggleScale",          // header scale toggle hook preserved
		"window.isSidebarCollapsed",   // sidebar collapse query preserved
		"window.setSidebarCollapsed",  // sidebar collapse setter preserved
	} {
		if !strings.Contains(body, want) {
			t.Errorf("theme script should contain %q, got:\n%s", want, body)
		}
	}
}
