package speedtest

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/labstack/echo/v5"

	"github.com/Landver/site-of-tools/platform"
	"github.com/Landver/site-of-tools/tools/iptools"
)

type handler struct {
	geo iptools.Looker
	lim *Limits
}

// Register wires speed.corpberry.com. The /__ paths are platform bulk paths: never gzipped or rate
// limited by ClientLimit, so these limits are theirs alone. lim nil means fresh limits.
func Register(e *echo.Echo, geo iptools.Looker, lim *Limits) {
	if lim == nil {
		lim = NewLimits(DefaultDailyBytes)
	}
	h := &handler{geo: geo, lim: lim}
	e.GET("/", h.index)
	transfer := platform.RateLimit(lim.Transfer, nil, limited)
	e.GET("/__down", h.down, sameOrigin, transfer)
	e.POST("/__up", h.up, sameOrigin, transfer)
}

func (h *handler) index(c *echo.Context) error {
	// CF-Ray is "<ray id>-<data centre>", e.g. "8f1c2b3a4d5e6f70-FRA".
	_, edge, _ := strings.Cut(c.Request().Header.Get("CF-Ray"), "-")
	if platform.WantsJSON(c) {
		return c.JSON(http.StatusOK, map[string]any{
			"method":             "Cloudflare's open-source speed test engine through Cloudflare: 90th percentile of per-request throughput, median latency.",
			"download":           "GET /__down?bytes=N returns N random bytes",
			"upload":             "POST /__up with a body of up to max_upload_bytes",
			"max_download_bytes": MaxDown,
			"max_upload_bytes":   MaxUp,
			"edge":               edge,
		})
	}
	conn := platform.Conn(c)
	if h.geo != nil {
		if res, err := h.geo.Lookup(c.Request().Context(), c.RealIP()); err == nil {
			conn = conn.WithNetwork(res.ConnNetwork())
		}
	}
	return c.Render(http.StatusOK, "speed/index", map[string]any{
		"Title":       "Speed test: download, upload, latency and bufferbloat",
		"Desc":        "Open-source internet speed test: download, upload, idle and loaded latency, jitter, and plain verdicts for streaming, gaming and video calls. No tracking, curl-able endpoints.",
		"Attribution": true, // IP2Location LITE credit, required wherever its data shows
		"Subdomain":   "speed",
		"Active":      "speed",
		"Conn":        conn,
		"Edge":        edge,
	})
}

// down sends exactly ?bytes= random bytes; bytes=0 is the latency probe.
func (h *handler) down(c *echo.Context) error {
	n, err := strconv.ParseInt(c.QueryParam("bytes"), 10, 64)
	if err != nil || n < 0 || n > MaxDown {
		return fail(c, http.StatusBadRequest, "bytes must be 0 to "+strconv.Itoa(MaxDown))
	}
	if n > 0 {
		release, code, msg := h.admit(c, n)
		if code != 0 {
			return fail(c, code, msg)
		}
		defer release()
	}
	w := c.Response()
	hd := w.Header()
	hd.Set(echo.HeaderContentType, echo.MIMEOctetStream)
	hd.Set(echo.HeaderCacheControl, "no-store, no-transform")
	hd.Set(echo.HeaderContentLength, strconv.FormatInt(n, 10))
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(transferTimeout))
	w.WriteHeader(http.StatusOK)
	_, _ = WriteN(w, n) // a client that stops reading is an ordinary end, not an error
	return nil
}

// up reads and discards the body; Content-Length may be absent, so a missing one is charged at the cap.
func (h *handler) up(c *echo.Context) error {
	r := c.Request()
	if r.ContentLength > MaxUp {
		return fail(c, http.StatusRequestEntityTooLarge, "upload is capped at "+strconv.Itoa(MaxUp)+" bytes")
	}
	if r.ContentLength != 0 {
		charge := r.ContentLength
		if charge < 0 {
			charge = MaxUp
		}
		release, code, msg := h.admit(c, charge)
		if code != 0 {
			return fail(c, code, msg)
		}
		defer release()
	}
	_ = http.NewResponseController(c.Response()).SetReadDeadline(time.Now().Add(transferTimeout))
	if _, err := io.Copy(io.Discard, http.MaxBytesReader(c.Response(), r.Body, MaxUp)); err != nil {
		if errors.As(err, new(*http.MaxBytesError)) {
			return fail(c, http.StatusRequestEntityTooLarge, "upload is capped at "+strconv.Itoa(MaxUp)+" bytes")
		}
		return fail(c, http.StatusRequestTimeout, "upload did not finish in time")
	}
	c.Response().Header().Set(echo.HeaderCacheControl, "no-store")
	return c.NoContent(http.StatusOK)
}

// admit holds one transfer slot and spends the daily budget, or returns the refusal; the engine retries a
// 429 after Retry-After.
func (h *handler) admit(c *echo.Context, n int64) (release func(), code int, msg string) {
	ip := c.RealIP()
	if !h.lim.Busy.TryAcquire(ip, 1) {
		c.Response().Header().Set("Retry-After", "2")
		return nil, http.StatusTooManyRequests, platform.BusyMessage
	}
	if !h.lim.Budget.Spend(n) {
		h.lim.Busy.Release(ip, 1)
		return nil, http.StatusServiceUnavailable, "The speed test has used today's traffic budget. Try again tomorrow."
	}
	return func() { h.lim.Busy.Release(ip, 1) }, 0, ""
}

// sameOrigin refuses other sites' pages, so no one serves our bandwidth as theirs. Browsers always send
// Sec-Fetch-Site; curl sends none and is held by the same limits as a browser.
func sameOrigin(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c *echo.Context) error {
		switch c.Request().Header.Get("Sec-Fetch-Site") {
		case "", "same-origin", "none":
			return next(c)
		}
		return fail(c, http.StatusForbidden, "The speed test endpoints serve only speed.corpberry.com.")
	}
}

func limited(c *echo.Context) error {
	c.Response().Header().Set("Retry-After", "2")
	return fail(c, http.StatusTooManyRequests, platform.LimitedMessage)
}

func fail(c *echo.Context, code int, msg string) error {
	c.Response().Header().Set(echo.HeaderCacheControl, "no-store")
	return c.JSON(code, map[string]string{"error": msg})
}

func SitemapPages() ([]platform.Page, error) {
	return []platform.Page{{Path: "/"}}, nil
}
