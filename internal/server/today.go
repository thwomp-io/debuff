package server

import (
	"fmt"
	"time"
)

// Pages are titled with what they list and laid out as tables with column headers. A heading is a label, never a
// sentence about the data: the numbers sit in their columns, where they can be compared.

// Lag draws how far an app's engine trails the newest fix any finding names. The bar's length is the lag, so a
// longer bar is worse; a mark inside it is a known-exploited fix released since the engine stopped, which the app
// therefore lacks.
type Lag struct {
	Width int   // 0 to 1000, how far behind
	Ticks []int // 0 to 1000, where each known-exploited fix falls
	Text  string
}

// The bar's whole width is this long. An engine older than that fills it.
const lagSpan = 365 * 24 * time.Hour

// The bar never empties: a sliver says "something is here" where a blank track would read as missing data.
const lagFloor = 30

// lagPosition is how far back a date sits from newest, on the bar's scale.
func lagPosition(date string, newest time.Time) (int, time.Duration, bool) {
	t, err := time.Parse(time.DateOnly, date)
	if err != nil {
		return 0, 0, false
	}
	age := max(newest.Sub(t), 0)
	// In hours: a year of nanoseconds times a thousand doesn't fit in the type.
	return min(int(age.Hours()*1000/lagSpan.Hours()), 1000), age, true
}

// lagText is the lag in the column headed "Engine behind".
func lagText(age time.Duration) string {
	days := int(age.Hours() / 24)
	switch {
	case days < 14:
		return "Under 2 weeks"
	case days < 60:
		return fmt.Sprintf("%d weeks", days/7)
	case days < 365:
		return fmt.Sprintf("%d months", days/30)
	case days < 730:
		return "Over a year"
	}
	return fmt.Sprintf("%d years", days/365)
}

// lagFor measures an app against the newest fix any finding names, which stands for "current". The app's
// oldest open fix is where its engine stopped. Nil when there is no date to measure from.
func lagFor(oldest string, rows []Row, newest time.Time) *Lag {
	width, age, ok := lagPosition(oldest, newest)
	if !ok || newest.IsZero() {
		return nil
	}
	l := &Lag{Width: max(width, lagFloor), Text: lagText(age)}
	seen := map[int]bool{}
	for _, r := range rows {
		if !r.KEV {
			continue
		}
		if pos, _, ok := lagPosition(r.Sort, newest); ok && !seen[pos] {
			seen[pos] = true
			l.Ticks = append(l.Ticks, min(max(pos, 2), 996))
		}
	}
	return l
}

// newestFix is the latest date any finding carries: the nearest thing a scan has to "today's engine".
func newestFix(rows []Row) time.Time {
	var newest time.Time
	for _, r := range rows {
		if t, err := time.Parse(time.DateOnly, r.Sort); err == nil && t.After(newest) {
			newest = t
		}
	}
	return newest
}

// Installed is the version in the Installed column: the bundle's when the bundle is what is behind.
func (c Card) Installed() string {
	if c.Facts.InstallerBehind() {
		return c.Facts.Version
	}
	return c.Facts.Shown()
}

// Available is the version to move to. Empty when nothing newer is known.
func (c Card) Available() string {
	if c.UpdateAvailable() || c.Facts.InstallerBehind() {
		return c.Facts.Latest
	}
	return ""
}

// WaitingNote stands in the "Engine behind" column for an app with no engine to measure.
func (c Card) WaitingNote() string {
	if c.Facts.Kind == kindHomebrew {
		return "No newer formula"
	}
	return "Newest listed"
}
