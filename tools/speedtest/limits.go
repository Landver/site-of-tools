package speedtest

import (
	"sync"
	"time"

	"github.com/Landver/site-of-tools/platform"
)

const (
	MaxDown = 50_000_000 // the largest step the page asks for
	MaxUp   = 30_000_000 // under Cloudflare's 100 MB request-body cap

	DefaultDailyBytes = 150_000_000_000 // about 500 full tests a day

	// transferTimeout ends a stalled transfer well before Cloudflare's 100 s 524.
	transferTimeout = 30 * time.Second
)

// Limits are built once in main.go. One test is ~100 requests, mostly empty pings, one transfer at a time.
type Limits struct {
	Transfer platform.Limiter // every /__down and /__up, pings included
	Busy     *platform.Cap    // byte-carrying transfers in flight: the uplink is shared with every other site
	Budget   *Budget
}

func NewLimits(dailyBytes int64) *Limits {
	return &Limits{
		Transfer: platform.NewLimiter(10, 100),
		Busy:     platform.NewCap(3),
		Budget:   NewBudget(dailyBytes, time.Now),
	}
}

// Budget caps the bytes every client moves per UTC day, so the test can't dominate the zone's traffic
// (Cloudflare's CDN terms on large files). A zero limit turns transfers off.
type Budget struct {
	mu    sync.Mutex
	limit int64
	used  int64
	day   int64
	now   func() time.Time
}

func NewBudget(limit int64, now func() time.Time) *Budget {
	return &Budget{limit: limit, now: now}
}

// Spend charges n up front, so an aborted transfer still counts.
func (b *Budget) Spend(n int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if day := b.now().UTC().Unix() / 86400; day != b.day {
		b.day, b.used = day, 0
	}
	if b.used+n > b.limit {
		return false
	}
	b.used += n
	return true
}
