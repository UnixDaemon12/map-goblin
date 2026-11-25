package server

import (
	"fmt"
	"time"
)

// ago says a duration in the largest whole unit: "40 s", "12 min", "3 h",
// "4 days".
func ago(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d s", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h", int(d.Hours()))
	}
	return fmt.Sprintf("%d days", int(d.Hours()/24))
}

// tryAgainIn says how long a refused attempt must wait, rounded up, so it
// never says less than the wait: "40 s", "12 min", "2 h". (ago rounds
// down.)
func tryAgainIn(wait time.Duration) string {
	wait = max(wait, 0)
	up := func(unit time.Duration) int64 { return int64((wait + unit - 1) / unit) }
	switch {
	case wait <= time.Minute:
		return fmt.Sprintf("%d s", up(time.Second))
	case wait <= time.Hour:
		return fmt.Sprintf("%d min", up(time.Minute))
	}
	return fmt.Sprintf("%d h", up(time.Hour))
}
