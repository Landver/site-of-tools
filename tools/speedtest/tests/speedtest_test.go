package tests

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/labstack/echo/v5"

	"github.com/Landver/site-of-tools/platform"
	"github.com/Landver/site-of-tools/tools/speedtest"
)

// newApp builds through NewApp, so gzip and the request log are the production stack.
func newApp(lim *speedtest.Limits) *echo.Echo {
	e := platform.NewApp(nil, fstest.MapFS{}, false, nil)
	speedtest.Register(e, nil, lim)
	return e
}

func do(e *echo.Echo, method, target string, body io.Reader, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, body)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	return rec
}

// TestDownSendsExactBytesUncompressed: a gzipped or short body would make the engine's throughput wrong.
func TestDownSendsExactBytesUncompressed(t *testing.T) {
	const n = 3<<20 + 5
	rec := do(newApp(nil), http.MethodGet, "/__down?bytes="+strconv.Itoa(n), nil, map[string]string{"Accept-Encoding": "gzip"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Body.Len(); got != n {
		t.Errorf("body = %d bytes, want %d", got, n)
	}
	for k, want := range map[string]string{
		"Content-Encoding": "",
		"Content-Type":     "application/octet-stream",
		"Cache-Control":    "no-store, no-transform",
		"Content-Length":   strconv.Itoa(n),
	} {
		if got := rec.Header().Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
}

func TestDownBytesParam(t *testing.T) {
	cases := []struct {
		q    string
		want int
	}{
		{"0", http.StatusOK},
		{"1", http.StatusOK},
		{strconv.Itoa(speedtest.MaxDown + 1), http.StatusBadRequest},
		{"-1", http.StatusBadRequest},
		{"1e6", http.StatusBadRequest},
		{"", http.StatusBadRequest},
	}
	e := newApp(nil)
	for _, c := range cases {
		if rec := do(e, http.MethodGet, "/__down?bytes="+c.q, nil, nil); rec.Code != c.want {
			t.Errorf("bytes=%q: status = %d, want %d", c.q, rec.Code, c.want)
		}
	}
}

func TestUp(t *testing.T) {
	e := newApp(nil)
	if rec := do(e, http.MethodPost, "/__up?bytes=1000000", bytes.NewReader(make([]byte, 1_000_000)), nil); rec.Code != http.StatusOK {
		t.Errorf("1 MB upload: status = %d, want 200", rec.Code)
	}
	// Declared too large: refused before a byte is read.
	req := httptest.NewRequest(http.MethodPost, "/__up", strings.NewReader("x"))
	req.ContentLength = speedtest.MaxUp + 1
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("declared oversize: status = %d, want 413", rec.Code)
	}
	// Undeclared length: the read itself stops at the cap.
	req = httptest.NewRequest(http.MethodPost, "/__up", strings.NewReader(strings.Repeat("0", speedtest.MaxUp+1)))
	req.ContentLength = -1
	rec = httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("streamed oversize: status = %d, want 413", rec.Code)
	}
}

// TestOtherSitesRefused: another site's page must not be able to use the endpoints as its bandwidth.
func TestOtherSitesRefused(t *testing.T) {
	e := newApp(nil)
	for site, want := range map[string]int{
		"":            http.StatusOK, // curl
		"none":        http.StatusOK,
		"same-origin": http.StatusOK,
		"same-site":   http.StatusForbidden,
		"cross-site":  http.StatusForbidden,
	} {
		hdr := map[string]string{"Sec-Fetch-Site": site}
		if rec := do(e, http.MethodGet, "/__down?bytes=10", nil, hdr); rec.Code != want {
			t.Errorf("down, Sec-Fetch-Site %q: status = %d, want %d", site, rec.Code, want)
		}
		if rec := do(e, http.MethodPost, "/__up", strings.NewReader("0000"), hdr); rec.Code != want {
			t.Errorf("up, Sec-Fetch-Site %q: status = %d, want %d", site, rec.Code, want)
		}
	}
}

// TestBusy: with every slot held elsewhere a transfer is told to retry, while a ping still answers.
func TestBusy(t *testing.T) {
	lim := speedtest.NewLimits(1 << 40)
	e := newApp(lim)
	for _, other := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.3"} {
		if !lim.Busy.TryAcquire(other, 1) {
			t.Fatalf("setup: slot for %s refused", other)
		}
	}
	rec := do(e, http.MethodGet, "/__down?bytes=10", nil, nil)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Errorf("busy: status = %d, Retry-After = %q; want 429 with Retry-After", rec.Code, rec.Header().Get("Retry-After"))
	}
	if rec := do(e, http.MethodGet, "/__down?bytes=0", nil, nil); rec.Code != http.StatusOK {
		t.Errorf("ping while busy: status = %d, want 200", rec.Code)
	}
}

func TestDailyBudget(t *testing.T) {
	e := newApp(speedtest.NewLimits(10))
	got := []int{
		do(e, http.MethodGet, "/__down?bytes=11", nil, nil).Code,
		do(e, http.MethodGet, "/__down?bytes=6", nil, nil).Code,
		do(e, http.MethodPost, "/__up", strings.NewReader("0000"), nil).Code,
		do(e, http.MethodGet, "/__down?bytes=1", nil, nil).Code,
		do(e, http.MethodGet, "/__down?bytes=0", nil, nil).Code,
	}
	want := []int{503, 200, 200, 503, 200}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("statuses (-want +got):\n%s", diff)
	}
	if rec := do(newApp(speedtest.NewLimits(0)), http.MethodGet, "/__down?bytes=1", nil, nil); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("zero budget: status = %d, want 503 (transfers off)", rec.Code)
	}
}

func TestBudgetResetsEachUTCDay(t *testing.T) {
	now := time.Date(2026, 11, 28, 23, 59, 0, 0, time.UTC)
	b := speedtest.NewBudget(10, func() time.Time { return now })
	got := []bool{b.Spend(10), b.Spend(1)}
	now = now.Add(2 * time.Minute)
	got = append(got, b.Spend(10))
	if diff := cmp.Diff([]bool{true, false, true}, got); diff != "" {
		t.Errorf("Spend (-want +got):\n%s", diff)
	}
}

func TestTransferRateLimit(t *testing.T) {
	lim := speedtest.NewLimits(1 << 40)
	lim.Transfer = platform.NewLimiter(0.001, 2)
	e := newApp(lim)
	got := []int{}
	for range 3 {
		got = append(got, do(e, http.MethodGet, "/__down?bytes=0", nil, nil).Code)
	}
	if diff := cmp.Diff([]int{200, 200, 429}, got); diff != "" {
		t.Errorf("statuses (-want +got):\n%s", diff)
	}
}

func TestWriteNCyclesTheBlock(t *testing.T) {
	var b bytes.Buffer
	const n = 2<<20 + 3
	sent, err := speedtest.WriteN(&b, n)
	if err != nil || sent != n || b.Len() != n {
		t.Fatalf("WriteN = %d, %v; buffer %d; want %d", sent, err, b.Len(), n)
	}
	if p := b.Bytes(); !bytes.Equal(p[:3], p[1<<20:1<<20+3]) || bytes.Equal(p[:1<<20], make([]byte, 1<<20)) {
		t.Error("want one random MiB repeated")
	}
}

// TestInfoJSON: curl gets the endpoint description, with the Cloudflare data centre from CF-Ray.
func TestInfoJSON(t *testing.T) {
	e := newApp(nil)
	for ray, want := range map[string]string{
		"8f1c2b3a4d5e6f70-FRA": "FRA",
		"8f1c2b3a4d5e6f70-":    "",
		"8f1c2b3a4d5e6f70":     "",
		"":                     "",
	} {
		rec := do(e, http.MethodGet, "/", nil, map[string]string{"Accept": "application/json", "CF-Ray": ray})
		var got map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("CF-Ray %q: status %d, %v", ray, rec.Code, err)
		}
		if got["edge"] != want || got["max_download_bytes"] != float64(speedtest.MaxDown) || got["max_upload_bytes"] != float64(speedtest.MaxUp) {
			t.Errorf("CF-Ray %q: got %v, want edge %q and the byte caps", ray, got, want)
		}
	}
}
