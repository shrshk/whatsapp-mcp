package main

import "testing"

func TestHistoryDays(t *testing.T) {
	for in, want := range map[string]uint32{"": 0, "1": 1, "120": 120, "365": 365} {
		if got, err := historyDays(in); err != nil || got != want {
			t.Errorf("historyDays(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"0", "366", "-5", "ten", "1.5"} {
		if _, err := historyDays(in); err == nil {
			t.Errorf("historyDays(%q) should fail", in)
		}
	}
}
