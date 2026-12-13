package server

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/thwomp-io/debuff/internal/resolve"
	"github.com/thwomp-io/debuff/internal/snapshot"
)

// A page is titled with what it lists, and its sections with what they hold and how many: labels, never
// sentences about the data.
func TestHeadingsAreLabels(t *testing.T) {
	h1 := regexp.MustCompile(`<h1>([^<]*)</h1>`)
	for query, want := range map[string]string{
		"": "Today", "?view=updates": "Updates", "?view=exploited": "Exploited", "?view=confirmed": "Confirmed",
		"?view=machine": "Machine", "?view=changes": "Changes", "?app=Example+Mail": "Example Mail",
	} {
		v := demoView()
		v.Machine = DemoMachine()
		body := loaded(t, v, query)
		m := h1.FindAllStringSubmatch(body, -1)
		if len(m) != 1 || m[0][1] != want {
			t.Errorf("%q: title %q, want %q", query, m, want)
		}
		for _, h := range regexp.MustCompile(`<h[123][^>]*>(.*?)</h[123]>`).FindAllStringSubmatch(body, -1) {
			if strings.HasSuffix(regexp.MustCompile(`<[^>]+>`).ReplaceAllString(h[1], ""), ".") {
				t.Errorf("%q: a heading reads as a sentence: %q", query, h[1])
			}
		}
	}
	today := loaded(t, demoView(), "")
	for _, s := range []string{`Time-sensitive updates <span class="n">2</span>`, `Waiting on vendor <span class="n">1</span>`, `Other apps <span class="n">6</span>`} {
		if !strings.Contains(today, s) {
			t.Errorf("Today is missing %q", s)
		}
	}
	// An empty page keeps its title, and still never calls the machine safe or clean on its own account.
	body := loaded(t, View{Scanned: true, ScannedAt: time.Now()}, "")
	if !strings.Contains(body, "<h1>Today</h1>") || !strings.Contains(body, "<b>Nothing found in what was scanned</b><p>That isn&#39;t the same as safe") {
		t.Fatal(body)
	}
}

func TestTheLagBar(t *testing.T) {
	newest := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	rows := []Row{
		{KEV: true, Sort: "2026-09-02"},
		{KEV: true, Sort: "2026-09-02"}, // the same fix twice is one mark
		{KEV: true, Sort: "nonsense"},
		{Sort: "2026-11-01"}, // not exploited: no mark
	}
	l := lagFor("2026-06-04", rows, newest)
	if l == nil || l.Text != "6 months" {
		t.Fatalf("%+v", l)
	}
	// 180 days back on a 365-day bar: just short of half. The exploited fix, 90 days back, is newer than the
	// engine, so its mark falls inside the bar: a fix the app lacks.
	if l.Width < 485 || l.Width > 500 || len(l.Ticks) != 1 || l.Ticks[0] >= l.Width || l.Ticks[0] < 240 {
		t.Fatalf("%+v", l)
	}
	if old := lagFor("2020-01-01", nil, newest); old.Width != 1000 || old.Text != "6 years" {
		t.Fatalf("an engine older than the bar fills it: %+v", old)
	}
	if now := lagFor("2026-12-01", []Row{{KEV: true, Sort: "2026-12-01"}}, newest); now.Width != lagFloor || now.Ticks[0] < 2 || now.Text != "Under 2 weeks" {
		t.Fatalf("a current engine is still drawn, as a sliver: %+v", now)
	}
	if lagFor("", nil, newest) != nil || lagFor("2026-06-04", nil, time.Time{}) != nil {
		t.Fatal("nothing to measure draws nothing")
	}
	for days, want := range map[int]string{3: "Under 2 weeks", 21: "3 weeks", 100: "3 months", 400: "Over a year"} {
		if got := lagText(time.Duration(days) * 24 * time.Hour); got != want {
			t.Errorf("%d days: %q", days, got)
		}
	}
}

func TestOnlyAnEngineGetsALagBar(t *testing.T) {
	rows := []Row{
		{App: "Chat.app", CVE: "CVE-1", Severity: "High", Label: "Inferred", Sort: "2026-06-01"},
		{App: "tool", CVE: "CVE-2", Severity: "High", Label: "Confirmed", Sort: "2026-01-01"},
		{App: "Other.app", CVE: "CVE-3", Severity: "High", Label: "Inferred", Sort: "2026-12-01"},
	}
	v := View{Scanned: true, Rows: rows, Apps: map[string]AppFacts{
		"Chat.app": {Kind: kindElectron, Update: resolve.UpdateCurrent}, "tool": {Kind: kindHomebrew}, "Other.app": {Kind: kindElectron},
	}}
	d := buildPage("1", "", "", "", "", false, v)
	for _, c := range d.Waiting {
		if (c.App == "Chat.app") != (c.Lag != nil) {
			t.Errorf("%s: lag %+v", c.App, c.Lag)
		}
	}
	body := loaded(t, v, "")
	if strings.Count(body, `<svg viewBox="0 0 1000 10"`) != 1 || !strings.Contains(body, "No newer formula") || strings.Contains(body, "style=") {
		t.Fatal("one bar, a formula in words, and no inline style for the policy to refuse")
	}
}

func TestATodoRowCarriesItsButtonAndVersions(t *testing.T) {
	d := buildPage("1", "", "", "", "", true, demoView())
	if len(d.Cards) != 2 || d.Cards[0].Action == nil || d.Cards[0].Action.Button != "Open app" || d.Cards[1].Action.Cask != "example-notes" {
		t.Fatalf("each row to act on has the Updates page's action: %+v", d.Cards)
	}
	if c := d.Cards[0]; c.Installed() != "2.4.0" || c.Available() != "2.6.1" {
		t.Fatalf("%q → %q", c.Installed(), c.Available())
	}
	// An app whose code is current and whose installer is behind: the installer is what is installed and behind.
	if c := d.Cards[1]; c.Installed() != "1.0.3" || c.Available() != "1.2.0" {
		t.Fatalf("%q → %q", c.Installed(), c.Available())
	}
	if got := (Card{Count: 3, Facts: AppFacts{Kind: kindElectron, Version: "1.0"}}).Available(); got != "" {
		t.Fatalf("nothing known newer is left blank, which the page prints as Unknown: %q", got)
	}
	body := loaded(t, demoView(), "")
	if !strings.Contains(body, `<span class="mono new">2.6.1</span>`) || !strings.Contains(body, `title="The app updated its own code to v1.2.0.`) {
		t.Fatal(body)
	}
}

func TestTheMachinePageRows(t *testing.T) {
	m := DemoMachine()
	p := machinePage(View{Machine: m})
	if p.Summary() != "macOS 12.0, up 43 days" || (*MachinePage)(nil).Summary() != "" {
		t.Fatalf("%q", p.Summary())
	}
	for _, c := range p.Checks {
		if c.Name == "macOS" || c.Name == "Up since" {
			t.Fatalf("%s sits beside the title, not in the grid", c.Name)
		}
	}
	if p.Listeners[0].Reach() != "Any network" || p.Listeners[len(p.Listeners)-1].Reach() != "This Mac" {
		t.Fatalf("what anything can reach comes first: %+v", p.Listeners)
	}
	if !p.Jobs[0].Failed || p.Jobs[0].StateWord() != "Failing" || p.Jobs[0].Exit() != "78" {
		t.Fatalf("a failing job comes first: %+v", p.Jobs[0])
	}
	for _, c := range []struct {
		job         snapshot.Job
		state, exit string
	}{
		{snapshot.Job{}, "Root only", ""},
		{snapshot.Job{Known: true}, "Not loaded", ""},
		{snapshot.Job{Known: true, Loaded: true, Running: true}, "Running", ""},
		{snapshot.Job{Known: true, Loaded: true}, "Idle", "0"},
	} {
		j := JobRow{Job: c.job}
		if j.StateWord() != c.state || j.Exit() != c.exit {
			t.Errorf("%+v: %q %q", c.job, j.StateWord(), j.Exit())
		}
	}
}

func TestAProcessNamedForItsVersionIsCalledByItsFile(t *testing.T) {
	for _, c := range []struct{ command, path, want string }{
		{"2.1.339", "/home/you/bin/agent", "agent"},
		{"python3.12", "/opt/bin/python", "python3.12"},
		{"9lives", "", "9lives"},
	} {
		if got := (ListenerRow{snapshot.Listener{Command: c.command, Path: c.path}}).Name(); got != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

func TestAJobsOwnerIsWhoPutItThere(t *testing.T) {
	for label, want := range map[string]string{
		"com.example.sync.agent":  "Example",
		"homebrew.mxcl.exampledb": "Homebrew",
		"local.debuff.scan":       "Debuff",
		"Example Mail Bridge":     "Example",
		"Watchtool":               "Watchtool",
		"org.example":             "Example",
		"":                        "",
		"com..x":                  "",
	} {
		if got := (JobRow{Job: snapshot.Job{Label: label}}).Owner(); got != want {
			t.Errorf("%q: %q", label, got)
		}
	}
}

func TestCountsGroupTheirThousands(t *testing.T) {
	for n, want := range map[int]string{0: "0", 999: "999", 1000: "1,000", 6532: "6,532", 1234567: "1,234,567", -4200: "-4,200"} {
		if got := groupThousands(n); got != want {
			t.Errorf("%d: %q", n, got)
		}
	}
}
