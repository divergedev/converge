package converge

import (
	"testing"
	"time"
)

func TestIsPrototypeHandoffBranch(t *testing.T) {
	cases := []struct {
		branch string
		want   bool
	}{
		{"prototype-handoff/m-1", true},
		{"refs/heads/prototype-handoff/m-1", true},
		{"  Prototype-Handoff/screen-a  ", true},
		{"prototype-handoff/", false},
		{"refs/heads/prototype-handoff/", false},
		{"feat/prototype-handoff", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := IsPrototypeHandoffBranch(tc.branch); got != tc.want {
			t.Errorf("IsPrototypeHandoffBranch(%q) = %v, want %v", tc.branch, got, tc.want)
		}
	}
}

func TestIsPrototypeHandoffChange(t *testing.T) {
	bots := []string{"prototype-bot", "  handoff-relay  "}
	cases := []struct {
		name   string
		branch string
		author string
		want   bool
	}{
		{"branch prefix match", "prototype-handoff/ui-42", "alice", true},
		{"author match case-insensitive", "feat/ui-42", "Prototype-Bot", true},
		{"trimmed author match", "feat/ui-42", "HANDOFF-RELAY", true},
		{"normal engineering MR", "feat/ui-42", "alice", false},
		{"empty inputs", "", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsPrototypeHandoffChange(tc.branch, tc.author, bots); got != tc.want {
				t.Fatalf("IsPrototypeHandoffChange(%q, %q) = %v, want %v", tc.branch, tc.author, got, tc.want)
			}
		})
	}
}

func TestIsStalePrototypeHandoff(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name      string
		branch    string
		updatedAt time.Time
		now       time.Time
		ttl       time.Duration
		want      bool
	}{
		{"just under default 7d", "prototype-handoff/a", now.Add(-DefaultPrototypeHandoffTTL + time.Minute), now, 0, false},
		{"exact default 7d", "prototype-handoff/a", now.Add(-DefaultPrototypeHandoffTTL), now, 0, true},
		{"older than default 7d", "prototype-handoff/a", now.Add(-10 * 24 * time.Hour), now, 0, true},
		{"custom ttl met", "prototype-handoff/a", now.Add(-2 * time.Hour), now, 2 * time.Hour, true},
		{"non-prototype branch", "feat/a", now.Add(-30 * 24 * time.Hour), now, 0, false},
		{"zero updatedAt", "prototype-handoff/a", time.Time{}, now, 0, false},
		{"zero now", "prototype-handoff/a", now.Add(-10 * 24 * time.Hour), time.Time{}, 0, false},
		{"future updatedAt", "prototype-handoff/a", now.Add(time.Hour), now, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsStalePrototypeHandoff(tc.branch, tc.updatedAt, tc.now, tc.ttl); got != tc.want {
				t.Fatalf("IsStalePrototypeHandoff() = %v, want %v", got, tc.want)
			}
		})
	}
}
