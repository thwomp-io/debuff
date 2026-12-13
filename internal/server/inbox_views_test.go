package server

import (
	"strings"
	"testing"
	"time"

	"github.com/thwomp-io/debuff/internal/resolve"
	"github.com/thwomp-io/debuff/internal/snapshot"
)

func demoView() View {
	return View{Rows: DemoRows(), Apps: DemoApps(), Scanned: true, ScannedAt: time.Now(), Pending: DemoPending()}
}

func TestTheInboxLeadsWithWhatCanBeActedOn(t *testing.T) {
	d := buildPage("1", "", "", "", "", true, demoView())
	var act, waiting []string
	for _, c := range d.Cards {
		act = append(act, c.App)
	}
	for _, c := range d.Waiting {
		waiting = append(waiting, c.App)
	}
	// Mail has an update. Notes is current in code and behind in its installer, which is something to do.
	// Chat is on the newest version there is.
	if strings.Join(act, ",") != "Example Mail,Example Notes" || strings.Join(waiting, ",") != "Example Chat" {
		t.Fatalf("act on %v, waiting %v", act, waiting)
	}
	if d.Views[0].Name != "Today" || d.Views[0].Count != 2 {
		t.Fatalf("the inbox counts what can be acted on, got %+v", d.Views[0])
	}
	if w := d.Waiting[0]; w.Exploited != 1 || w.Critical != 1 || !strings.Contains(w.WaitingOn(), "Chromium 118, behind since") {
		t.Fatalf("a waiting line still says what is open and what it waits on: %+v %q", w, w.WaitingOn())
	}
	body := loaded(t, demoView(), "")
	first, then := strings.Index(body, "Time-sensitive updates"), strings.Index(body, "Waiting on vendor")
	if first < 0 || then < first {
		t.Fatal("what can be acted on comes first, then what waits on a vendor")
	}
}

func TestAFormulaWithNoUpdateWaitsAndOneWithAnUpdateDoesNot(t *testing.T) {
	for _, c := range []struct {
		facts AppFacts
		want  bool
	}{
		{AppFacts{Kind: kindHomebrew}, true},
		{AppFacts{Kind: kindHomebrew, Update: resolve.UpdateAvailable}, false},
		{AppFacts{Kind: kindElectron, Update: resolve.UpdateCurrent}, true},
		{AppFacts{Kind: kindElectron}, false}, // unknown never reads as nothing to do
		{AppFacts{Kind: kindElectron, Version: "1.0", CodeVersion: "1.2", Latest: "1.2", Update: resolve.UpdateCurrent}, false},
	} {
		if got := (Card{Facts: c.facts}).Waiting(); got != c.want {
			t.Errorf("%+v: waiting %v, want %v", c.facts, got, c.want)
		}
	}
}

func TestExploitedIsReadByCVE(t *testing.T) {
	d := buildPage("1", exploitedView, "", "", "", true, demoView())
	if len(d.CVEs) != 1 || len(d.CVEs[0].Apps) != 2 || d.CVEs[0].Apps[0].App != "Example Chat" {
		t.Fatalf("one CVE in two apps is one group: %+v", d.CVEs)
	}
	for _, v := range d.Views {
		if v.Name == "Known exploited" && v.Count != 1 {
			t.Fatalf("the count is of CVEs, not of findings: %d", v.Count)
		}
	}
	// An app's own page under this view is still its rows.
	if d := buildPage("1", exploitedView, "", "Example Mail", "", true, demoView()); len(d.CVEs) != 0 || len(d.Cards) != 1 {
		t.Fatal("an app's page lists its findings")
	}
}

func TestSearchNarrowsAnAppsPageAndNothingElse(t *testing.T) {
	d := buildPage("1", "", "all", "Example Mail", "DECODER", true, demoView())
	if len(d.Cards) != 1 || d.Cards[0].Count != 1 || d.Cards[0].Rows[0].CVE != "CVE-0000-0006" || d.Matching != "1 of 4 match" {
		t.Fatalf("a search matches titles whatever the case: %+v %q", d.Cards, d.Matching)
	}
	// What changed is compared over the same selection, or a search would read as findings closing.
	v := demoView()
	v.Previous = &Previous{Rows: DemoRows(), Apps: DemoApps(), ScannedAt: time.Now()}
	if d := buildPage("1", "", "all", "Example Mail", "decoder", true, v); d.Change == nil || !d.Change.None() {
		t.Fatalf("a search isn't a change: %+v", d.Change)
	}
	if d := buildPage("1", "", "all", "Example Mail", "cve-0000-0005", true, demoView()); d.Cards[0].Rows[0].Title != "Use after free in an example renderer" {
		t.Fatal("and CVE identifiers")
	}
	if d := buildPage("1", "", "", "", "decoder", true, demoView()); d.Query != "" || d.Matching != "" || len(d.Cards) != 2 {
		t.Fatal("the inbox has no search, so a q there changes nothing")
	}
	long := strings.Repeat("a", 500)
	if d := buildPage("1", "", "", "Example Mail", long, true, demoView()); len(d.Query) != maxQuery {
		t.Fatalf("an overlong search is cut: %d", len(d.Query))
	}
	body := loaded(t, demoView(), "?app=Example+Mail&min=all&q=%3Cscript%3E")
	if strings.Contains(body, "<script>") || !strings.Contains(body, "&lt;script&gt;") {
		t.Fatal("what was searched for comes back escaped")
	}
	if !strings.Contains(body, `min=critical&amp;q=%3Cscript%3E"`) {
		t.Fatal("changing the severity keeps the search")
	}
}

func scanOf(at time.Time, items []snapshot.Item, found ...snapshot.Finding) snapshot.Snapshot {
	return snapshot.Snapshot{Format: snapshot.Format, ScannedAt: at, Items: items, Findings: found}
}

func walkOf(scans ...snapshot.Snapshot) func(func(snapshot.Snapshot) bool) error {
	return func(fn func(snapshot.Snapshot) bool) error {
		for _, s := range scans {
			if !fn(s) {
				return nil
			}
		}
		return nil
	}
}

func TestHistorySaysWhatChangedAtEachDifferentScan(t *testing.T) {
	day := func(n int) time.Time { return time.Date(2026, 3, n, 6, 0, 0, 0, time.Local) }
	high := func(app, cve string) snapshot.Finding {
		return snapshot.Finding{App: app, CVE: cve, Severity: "High", Label: snapshot.Inferred}
	}
	chat1 := snapshot.Item{App: "Chat.app", AppVersion: "1.0"}
	chat2 := snapshot.Item{App: "Chat.app", AppVersion: "1.0", CodeVersion: "1.1"}
	old := snapshot.Item{App: "Old.app", AppVersion: "3.0"}
	tool := snapshot.Item{App: "tool", AppVersion: "2.0"}
	// A formula is listed only while an advisory is open on it, so its arrival isn't an install.
	formula := snapshot.Item{App: "formula", Kind: kindHomebrew, AppVersion: "9.1"}
	kev := high("Chat.app", "CVE-9")
	kev.KEV = true
	// Newest first, as Walk gives them. Days 4 and 3 found the same thing: one state, begun on day 3.
	h, err := BuildHistory(walkOf(
		scanOf(day(4), []snapshot.Item{chat2, tool, formula}, high("Chat.app", "CVE-2"), kev),
		scanOf(day(3), []snapshot.Item{chat2, tool, formula}, high("Chat.app", "CVE-2"), kev),
		scanOf(day(2), []snapshot.Item{chat1, old}, high("Chat.app", "CVE-1"), high("Chat.app", "CVE-2"), high("Old.app", "CVE-3"),
			snapshot.Finding{App: "Chat.app", CVE: "CVE-4", Severity: "Low"}),
		scanOf(day(1), []snapshot.Item{chat1, old}, high("Chat.app", "CVE-1"), high("Chat.app", "CVE-2"), high("Old.app", "CVE-3")),
	))
	if err != nil {
		t.Fatal(err)
	}
	// Day 2 differs from day 1 only by a Low, which this page doesn't count, so it has nothing to say.
	if len(h) != 1 {
		t.Fatalf("want one entry, got %+v", h)
	}
	e := h[0]
	if e.When != day(3).Format("Mon Jan 2, 3:04 PM") || e.ExploitedBefore != 0 || e.ExploitedNow != 1 {
		t.Fatalf("a state is dated from the first scan that found it: %+v", e)
	}
	want := []HistoryLine{
		{Name: "Chat", From: "1.0", To: "1.1", Closed: 1, New: 1},
		{Name: "Old", What: "removed", Closed: 1},
		{Name: "tool", What: "added", To: "2.0"},
	}
	if len(e.Lines) != len(want) {
		t.Fatalf("lines: %+v", e.Lines)
	}
	for i, l := range e.Lines {
		if l != want[i] {
			t.Errorf("line %d: %+v, want %+v", i, l, want[i])
		}
	}
}

func TestTheChangesPage(t *testing.T) {
	v := demoView()
	v.History = func() ([]HistoryEntry, error) { return DemoHistory(), nil }
	body := loaded(t, v, "?view=changes")
	for _, s := range []string{"<h1>Changes</h1>", "Tue Oct 1, 8:30 AM", `<span class="mono dim">7.1.0</span> → <span class="mono">7.1.2</span>`, ">Removed<", `>Added</span> <span class="mono">4.2.0</span>`, `<td class="r">6</td>`, `class="exploited">2</b>`} {
		if !strings.Contains(body, s) {
			t.Errorf("missing %q", s)
		}
	}
	if strings.Contains(body, `aria-label="Minimum severity"`) {
		t.Error("the severity control does nothing here, so it isn't shown")
	}
	v.History = nil
	if body := loaded(t, v, "?view=changes"); !strings.Contains(body, "No changes on record") {
		t.Error("no history is said, not left blank")
	}
	if body := loaded(t, demoView(), ""); !strings.Contains(body, `href="/?view=changes"`) {
		t.Error("the side panel links to it")
	}
}
