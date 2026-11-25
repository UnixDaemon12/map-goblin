package collect

import (
	"time"

	"github.com/UnixDaemon12/atlas/internal/contract"
	"github.com/UnixDaemon12/atlas/internal/sourcecfg"
)

// SystemClock stamps fetches from the wall clock, with the monotonic time
// since it was made (design 4 step 1, 9.5): both from one time.Now().
type SystemClock struct{ start time.Time }

// NewSystemClock returns a clock whose monotonic origin is now.
func NewSystemClock() *SystemClock { return &SystemClock{start: time.Now()} }

// Stamp returns the wall time and the monotonic time since the clock was
// made. The monotonic reading is at least 1 ns, so the store always takes
// it (zero means none).
func (c *SystemClock) Stamp() (contract.Time, time.Duration) {
	now := time.Now()
	return contract.TimeOf(now), max(now.Sub(c.start), 1)
}

// Timing (design 9.4, 16.3).
const (
	FirstRunMin = 5 * time.Second
	FirstRunMax = 30 * time.Second
	backoffBase = 60 * time.Second
	// TickEvery is the InputTick period (hourly purge, scope release).
	TickEvery = time.Hour
)

// intervalOf is a source's interval: its own (seconds) clamped to
// MinInterval..MaxInterval, or DefaultInterval for 0.
func intervalOf(sec int) time.Duration {
	if sec <= 0 {
		return DefaultInterval
	}
	return min(max(time.Duration(sec)*time.Second, MinInterval), MaxInterval)
}

// firstRun is the wait before a source's first fetch after start or save:
// uniform 5 to 30 s.
func firstRun(u float64) time.Duration {
	return FirstRunMin + time.Duration(clamp01(u)*float64(FirstRunMax-FirstRunMin))
}

// jitter scales a wait by U(0.9, 1.1).
func jitter(d time.Duration, u float64) time.Duration {
	return time.Duration(float64(d) * (0.9 + 0.2*clamp01(u)))
}

// backoff is the wait after the k-th failure in a row (k >= 1):
// min(max(interval, 30 min), 60 s * 2^(k-1)) * U(0.8, 1.2).
func backoff(k int, interval time.Duration, u float64) time.Duration {
	ceil := max(interval, MaxBackoff)
	d := backoffBase
	for i := 1; i < k && d < ceil; i++ {
		d *= 2
	}
	d = min(d, ceil)
	return time.Duration(float64(d) * (0.8 + 0.4*clamp01(u)))
}

// deadlineOf is a fetch deadline: the type's, never over interval/2.
func deadlineOf(typ string, t Type, interval time.Duration) time.Duration {
	d := t.Deadline
	if d <= 0 {
		d = ProxmoxDeadline
		if typ == sourcecfg.TypeDocker {
			d = DockerDeadline
		}
	}
	return min(d, interval/2)
}

func clamp01(u float64) float64 {
	switch {
	case u < 0 || u != u:
		return 0
	case u >= 1:
		return 0.999999
	}
	return u
}
