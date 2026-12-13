package collect

import (
	"testing"
	"time"
)

const lsofSample = "p640\ncrapportd\nf14\nn*:49999\nf15\nn*:49999\np711\ncControlCenter\nf10\nn*:7000\np900\ncgitd\nf7\nn127.0.0.1:8322\nf8\nn[::1]:8322\nf9\nn[::]:8300\np901\ncexampled\nf3\nn192.0.2.10:9191\n"

func TestParseListeners(t *testing.T) {
	got := ParseListeners(lsofSample)
	want := []Listener{
		{Command: "rapportd", Path: "640", Address: "*", Port: 49999, Open: true}, // once, though held twice
		{Command: "ControlCenter", Path: "711", Address: "*", Port: 7000, Open: true},
		{Command: "gitd", Path: "900", Address: "127.0.0.1", Port: 8322},
		{Command: "gitd", Path: "900", Address: "::1", Port: 8322},
		{Command: "gitd", Path: "900", Address: "::", Port: 8300, Open: true},
		{Command: "exampled", Path: "901", Address: "192.0.2.10", Port: 9191}, // one address isn't every interface
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d: %+v, want %+v", i, got[i], want[i])
		}
	}
	if len(ParseListeners("nnonsense\nn*:notaport\nn*:70000\nn:1\n")) != 0 {
		t.Fatal("a line that isn't an address and a port is left out")
	}
}

func FuzzParseListeners(f *testing.F) {
	f.Add(lsofSample)
	f.Add("n:\nc\np")
	f.Fuzz(func(t *testing.T, s string) {
		for _, l := range ParseListeners(s) {
			if l.Port < 1 || l.Port > 65535 {
				t.Fatalf("port %d", l.Port)
			}
		}
	})
}

const servicesSample = `gui/501 = {
	type = user
	services = {
		       0      0 	com.example.timer
		   73736    -15 	com.example.serve
		       0     78 	com.example.broken
		    1945      - 	Example Mail Bridge
		       0      - 	com.example.never
	}
	other = {
		       0      9 	not.a.service
	}
}`

func TestParseServicesAndWhatCountsAsFailed(t *testing.T) {
	st := ParseServices(servicesSample)
	if len(st) != 5 || st["not.a.service"].exit != 0 {
		t.Fatalf("only the services table is read: %+v", st)
	}
	for label, want := range map[string]bool{
		"com.example.timer":   false,
		"com.example.serve":   false, // running: -15 is the signal that restarted it
		"com.example.broken":  true,
		"Example Mail Bridge": false,
		"com.example.never":   false,
	} {
		s := st[label]
		j := Job{Label: label, Known: true, Loaded: true, Running: s.running, LastExit: s.exit}
		if j.Failed() != want {
			t.Errorf("%s: failed %v, want %v (%+v)", label, j.Failed(), want, s)
		}
	}
	// A daemon's state can't be read, and a job launchd doesn't have isn't failing.
	if (Job{LastExit: 1}).Failed() || (Job{Known: true, LastExit: 1}).Failed() {
		t.Fatal("unknown and not loaded are not failures")
	}
}

func FuzzParseServices(f *testing.F) {
	f.Add(servicesSample)
	f.Add("services = {\n 1 2 3\n")
	f.Fuzz(func(_ *testing.T, s string) { _ = ParseServices(s) })
}

func TestChecksNeverReadAnUnknownAsOn(t *testing.T) {
	if c := onOff("x", "FileVault is On.", "is On", "is Off", "d"); c.State != CheckOK || c.Value != "On" {
		t.Fatalf("%+v", c)
	}
	if c := onOff("x", "FileVault is Off.", "is On", "is Off", "d"); c.State != CheckAttention || c.Detail != "d" {
		t.Fatalf("%+v", c)
	}
	for _, answer := range []string{"", "command not found", "You need administrator access"} {
		if c := onOff("x", answer, "is On", "is Off", "d"); c.State != CheckUnknown {
			t.Fatalf("%q: %+v", answer, c)
		}
	}
}

func TestUptime(t *testing.T) {
	now := time.Date(2026, 3, 20, 12, 0, 0, 0, time.Local)
	boot, ok := ParseBoot("{ sec = 1767268800, usec = 0 } Thu Jan  1 12:00:00 2026")
	if !ok || boot.Unix() != 1767268800 {
		t.Fatal(boot, ok)
	}
	if _, ok := ParseBoot("nonsense"); ok {
		t.Fatal("nonsense isn't a boot time")
	}
	if c := uptimeCheck(now.Add(-36*time.Hour), true, now); c.State != CheckOK || c.Value != "Mar 19 (1 day)" {
		t.Fatalf("%+v", c)
	}
	if c := uptimeCheck(now.AddDate(0, 0, -40), true, now); c.State != CheckNote || c.Detail == "" {
		t.Fatalf("a long uptime is worth a note: %+v", c)
	}
	if c := uptimeCheck(time.Time{}, false, now); c.State != CheckUnknown {
		t.Fatalf("%+v", c)
	}
	if c := uptimeCheck(now.Add(time.Hour), true, now); c.State != CheckUnknown {
		t.Fatalf("a boot time in the future isn't believed: %+v", c)
	}
}
