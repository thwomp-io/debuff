package server

import (
	"strings"
	"testing"
	"time"

	"github.com/thwomp-io/debuff/internal/snapshot"
)

func machineDemoView() View {
	v := demoView()
	v.Machine = DemoMachine()
	v.Previous = DemoPrevious()
	return v
}

func TestTheMachinePage(t *testing.T) {
	body := loaded(t, machineDemoView(), "?view=machine")
	for _, s := range []string{
		"<h1>Machine</h1>", "<span>macOS 12.0, up 43 days</span>", "Protections", "<dt>FileVault</dt><dd class=\"\">On</dd>",
		`title="Off, and 2 services here listen on every interface."><dt>Firewall</dt><dd class="off">Off</dd>`,
		`Listening ports <span class="n">5</span>`, `<td class="off">Any network</td>`, `<td class="mono">192.168.1.20</td>`, `<td class="dim">This Mac</td>`,
		`Launch jobs <span class="n">8</span>`, `<span class="mono">com.example.helper.new</span> <span class="tag"`, `<td class="off">Failing</td><td class="r mono off">78</td>`,
		"Root only", "Not loaded", ">Idle<",
	} {
		if !strings.Contains(body, s) {
			t.Errorf("missing %q", s)
		}
	}
	if strings.Count(body, `>New</span>`) != 1 {
		t.Error("only the job that wasn't there before is new")
	}
	if strings.Contains(body, `aria-label="Minimum severity"`) || strings.Contains(body, "<form class=\"act") {
		t.Error("the page has no severity control and nothing to press but Rescan")
	}
	// Two protections off, one failed job, one new job.
	d := buildPage("1", "", "", "", "", true, machineDemoView())
	for _, v := range d.Views {
		if v.Name == "Machine" && v.Count != 4 {
			t.Errorf("the side panel counts what is worth a look: %d", v.Count)
		}
	}
}

func TestAScanFromBeforeTheMachineWasReadSaysSo(t *testing.T) {
	body := loaded(t, View{Scanned: true, ScannedAt: time.Now()}, "?view=machine")
	if !strings.Contains(body, "Not read yet") || strings.Contains(body, "Nothing of this user's is listening") {
		t.Fatal("no reading must not look like nothing listening")
	}
}

func TestNothingIsNewWithoutAnEarlierReading(t *testing.T) {
	v := machineDemoView()
	v.Previous.Jobs = nil // the earlier scan is from before jobs were read
	p := machinePage(v)
	for _, j := range p.Jobs {
		if j.New {
			t.Fatalf("%s: every job would look new", j.Label)
		}
	}
	if p.NewSince != "" {
		t.Fatal(p.NewSince)
	}
}

func TestAFirewallOffWithNothingExposedIsANote(t *testing.T) {
	v := View{Scanned: true, Machine: &snapshot.Machine{
		Checks:    []snapshot.Check{{Name: "Firewall", State: "attention", Value: "Off"}},
		Listeners: []snapshot.Listener{{Command: "x", Address: "127.0.0.1", Port: 1}},
	}}
	if p := machinePage(v); p.Attention != 0 || p.Checks[0].State != checkNote {
		t.Fatalf("%+v", p)
	}
}

func TestChangesNamesJobsThatCameAndWent(t *testing.T) {
	day := func(n int) time.Time { return time.Date(2026, 3, n, 6, 0, 0, 0, time.Local) }
	with := func(at time.Time, labels ...string) snapshot.Snapshot {
		m := &snapshot.Machine{}
		for _, l := range labels {
			m.Jobs = append(m.Jobs, snapshot.Job{Label: l, Kind: "user agent"})
		}
		return snapshot.Snapshot{Format: snapshot.Format, ScannedAt: at, Machine: m}
	}
	h, err := BuildHistory(walkOf(
		with(day(3), "a", "c"),
		with(day(2), "a", "b"),
		snapshot.Snapshot{Format: snapshot.Format, ScannedAt: day(1)}, // from before jobs were read
	))
	if err != nil {
		t.Fatal(err)
	}
	// The day jobs were first read isn't a day every job was added.
	if len(h) != 1 || len(h[0].Lines) != 2 {
		t.Fatalf("%+v", h)
	}
	if h[0].Lines[0] != (HistoryLine{Name: "b", What: "launchd job removed"}) || h[0].Lines[1] != (HistoryLine{Name: "c", What: "launchd job added"}) {
		t.Fatalf("%+v", h[0].Lines)
	}
}
