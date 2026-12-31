package notify

import (
	"testing"
	"time"
)

func TestBusinessHoursElapsedAndWithin(t *testing.T) {
	bh := BusinessHoursConfig{
		Timezone: "America/Los_Angeles",
		Start:    "09:00",
		End:      "17:00",
	}
	loc, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		t.Fatalf("LoadLocation: %v", err)
	}

	// Friday 16:00 -> Monday 10:00 = 1h (Fri) + 0h (Sat/Sun) + 1h (Mon) = 2h.
	fri := time.Date(2026, time.January, 9, 16, 0, 0, 0, loc)
	mon := time.Date(2026, time.January, 12, 10, 0, 0, 0, loc)
	got, err := BusinessHoursElapsed(fri, mon, bh)
	if err != nil || got != 2*time.Hour {
		t.Fatalf("fri->mon elapsed = (%v, %v), want 2h", got, err)
	}

	// Weekend only = 0.
	sat := time.Date(2026, time.January, 10, 10, 0, 0, 0, loc)
	sun := time.Date(2026, time.January, 11, 18, 0, 0, 0, loc)
	if got, err := BusinessHoursElapsed(sat, sun, bh); err != nil || got != 0 {
		t.Fatalf("weekend elapsed = (%v, %v), want 0", got, err)
	}

	// Multi-week: Mon 09:00 -> next Fri 17:00 = 10 workdays * 8h = 80h.
	w1Mon := time.Date(2026, time.January, 5, 9, 0, 0, 0, loc)
	w2Fri := time.Date(2026, time.January, 16, 17, 0, 0, 0, loc)
	if got, err := BusinessHoursElapsed(w1Mon, w2Fri, bh); err != nil || got != 80*time.Hour {
		t.Fatalf("2-week elapsed = (%v, %v), want 80h", got, err)
	}

	// DST spring-forward Sunday (2026-03-08) in America/Los_Angeles: Fri 16:00 -> Mon 10:00 = 2h.
	preSpring := time.Date(2026, time.March, 6, 16, 0, 0, 0, loc)
	postSpring := time.Date(2026, time.March, 9, 10, 0, 0, 0, loc)
	if got, err := BusinessHoursElapsed(preSpring, postSpring, bh); err != nil || got != 2*time.Hour {
		t.Fatalf("spring DST elapsed = (%v, %v), want 2h", got, err)
	}

	// DST fall-back Sunday (2026-11-01) in America/Los_Angeles: Fri 16:00 -> Mon 10:00 = 2h.
	preFall := time.Date(2026, time.October, 30, 16, 0, 0, 0, loc)
	postFall := time.Date(2026, time.November, 2, 10, 0, 0, 0, loc)
	if got, err := BusinessHoursElapsed(preFall, postFall, bh); err != nil || got != 2*time.Hour {
		t.Fatalf("fall DST elapsed = (%v, %v), want 2h", got, err)
	}

	// DST transition at local midnight (2026-09-06 00:00 in America/Santiago):
	// cursor must still advance cleanly without hanging.
	santiago, err := time.LoadLocation("America/Santiago")
	if err != nil {
		t.Fatalf("LoadLocation(America/Santiago): %v", err)
	}
	bhSantiago := BusinessHoursConfig{
		Timezone: "America/Santiago",
		Start:    "09:00",
		End:      "17:00",
	}
	santiagoStart := time.Date(2026, time.September, 4, 16, 0, 0, 0, santiago)
	santiagoEnd := time.Date(2026, time.September, 7, 10, 0, 0, 0, santiago)
	if got, err := BusinessHoursElapsed(santiagoStart, santiagoEnd, bhSantiago); err != nil || got != 2*time.Hour {
		t.Fatalf("America/Santiago midnight DST elapsed = (%v, %v), want 2h", got, err)
	}

	// IsWithinBusinessHours boundaries: [09:00, 17:00) Mon-Fri.
	for _, tc := range []struct {
		name string
		at   time.Time
		want bool
	}{
		{"mon 08:59", time.Date(2026, time.January, 12, 8, 59, 0, 0, loc), false},
		{"mon 09:00", time.Date(2026, time.January, 12, 9, 0, 0, 0, loc), true},
		{"mon 16:59", time.Date(2026, time.January, 12, 16, 59, 0, 0, loc), true},
		{"mon 17:00", time.Date(2026, time.January, 12, 17, 0, 0, 0, loc), false},
		{"sat 12:00", time.Date(2026, time.January, 10, 12, 0, 0, 0, loc), false},
	} {
		if ok, err := IsWithinBusinessHours(tc.at, bh); err != nil || ok != tc.want {
			t.Errorf("%s: got (%v, %v), want %v", tc.name, ok, err, tc.want)
		}
	}
}
