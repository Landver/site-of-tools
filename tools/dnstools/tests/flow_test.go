package tests

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/Landver/site-of-tools/platform"
)

// Bare pages don't count against the rate limit.
func TestBarePagesAreNotRateLimited(t *testing.T) {
	t.Parallel()
	e := newApp(t, &fakeLooker{set: sampleSet()}, nil)

	for i := range 40 {
		if rec := from(e, "/domain", "203.0.113.20:1234", map[string]string{"Accept": "text/html"}); rec.Code != http.StatusOK {
			t.Fatalf("bare page load %d: status %d, want 200", i+1, rec.Code)
		}
	}
}

// A full-page 429 is the shared alert, the same on every tool.
func TestRateLimitedPageIsTheSharedAlert(t *testing.T) {
	t.Parallel()
	e := newApp(t, &fakeLooker{set: sampleSet()}, nil)

	rec := first429(e, "/trace?name=example.com", "203.0.113.21:1234", map[string]string{"Accept": "text/html"})
	if rec == nil {
		t.Fatal("never hit the limit")
	}
	if body := rec.Body.String(); !strings.Contains(body, `class="alert-error"`) || !strings.Contains(body, platform.LimitedMessage) {
		t.Errorf("429 page = %q, want the shared alert", body)
	}
}

// htmx fragments carry nav, title and status out of band, and push the clean URL.
func TestFragmentCarriesNavTitleAndCleanURL(t *testing.T) {
	t.Parallel()
	e := newApp(t, &fakeLooker{set: sampleSet()}, nil)

	rec := do(t, e, "/?name="+url.QueryEscape("https://Example.com/pricing")+"&type=all",
		map[string]string{"HX-Request": "true"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`hx-swap-oob="true"`, `href="/domain?name=example.com"`,
		"<title>example.com · DNS Tools</title>",
		`id="dns-status" hx-swap-oob="innerHTML"`,
		"taken from what you entered",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("fragment is missing %q", want)
		}
	}
	if got := rec.Header().Get("HX-Push-Url"); got != "/?name=example.com&type=all" {
		t.Errorf("HX-Push-Url = %q, want the clean URL", got)
	}

	// A full page has no out-of-band copies.
	page := do(t, e, "/?name=example.com", map[string]string{"Accept": "text/html"}).Body.String()
	if n := strings.Count(page, `id="dns-nav"`); n != 1 {
		t.Errorf("full page renders %d navs, want 1", n)
	}
	if strings.Contains(page, "hx-swap-oob") {
		t.Error("full page carries an out-of-band swap")
	}
}
