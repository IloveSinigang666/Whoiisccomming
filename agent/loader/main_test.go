package main

import "testing"

// windowDelta: first observation counts in full; later windows count the
// increase only (the counters are monotonic since the map value was created).
func TestWindowDelta(t *testing.T) {
	for _, tc := range []struct {
		prev, cur uint64
		seen      bool
		want      int64
	}{
		{0, 1500, false, 1500},   // first sight — full value
		{1500, 4200, true, 2700}, // steady growth — delta only
		{4200, 4200, true, 0},    // idle window
		{0, 0, false, 0},
	} {
		if got := windowDelta(tc.prev, tc.cur, tc.seen); got != tc.want {
			t.Errorf("windowDelta(%d,%d,%v) = %d, want %d", tc.prev, tc.cur, tc.seen, got, tc.want)
		}
	}
}
