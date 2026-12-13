package server

import (
	"slices"
	"strings"
	"time"

	"github.com/thwomp-io/debuff/internal/snapshot"
)

// HistoryLine is what happened to one app between two scans that differ.
type HistoryLine struct {
	Name        string
	What        string // "added" or "removed"; empty for an app present in both
	From, To    string // its version, when that moved
	Closed, New int    // findings at High and above
}

// WhatLabel is What as the Change column prints it, capitalized.
func (l HistoryLine) WhatLabel() string {
	if l.What == "" {
		return ""
	}
	return strings.ToUpper(l.What[:1]) + l.What[1:]
}

// Moved: the app's version changed.
func (l HistoryLine) Moved() bool { return l.From != l.To && l.From != "" && l.To != "" }

// HistoryEntry is one scan that found something different from the scan before it.
type HistoryEntry struct {
	When                          string
	Lines                         []HistoryLine
	ExploitedBefore, ExploitedNow int
}

// ExploitedMoved: the count of known-exploited findings changed.
func (e HistoryEntry) ExploitedMoved() bool { return e.ExploitedBefore != e.ExploitedNow }

// How far back the Changes page goes. Pruning keeps about this many states anyway.
const historyLimit = 30

// machineState is the little of a scan that the Changes page compares. A decoded scan is megabytes, so only
// this is kept while walking back through them.
type machineState struct {
	at       time.Time
	print    string
	versions map[string]string
	// advised: listed only while it has an open advisory, like a Homebrew formula. Its coming and going says an
	// advisory opened or closed, not that anything was installed or removed.
	advised map[string]bool
	found   map[string]string // app + NUL + CVE at High and above → app
	exploit int
	// jobs is the launchd jobs by label. Nil when the scan didn't read them, which isn't the same as none.
	jobs map[string]bool
}

func reduce(s snapshot.Snapshot) machineState {
	st := machineState{at: s.ScannedAt, print: snapshot.Fingerprint(s), versions: map[string]string{}, found: map[string]string{}, advised: map[string]bool{}}
	for _, it := range s.Items {
		v := it.AppVersion
		if it.CodeVersion != "" {
			v = it.CodeVersion
		}
		st.versions[it.App] = v
		if it.Kind == kindHomebrew {
			st.advised[it.App] = true
		}
	}
	st.jobs = jobSet(s.Machine)
	for _, f := range s.Findings {
		if f.KEV {
			st.exploit++
		}
		if f.KEV || (!f.Absent && severityRank(f.Severity) >= 3) {
			st.found[f.App+"\x00"+f.CVE] = f.App
		}
	}
	return st
}

// BuildHistory walks the scans newest first and says what changed at each one that differed from the scan
// before. Several scans that found the same thing are one state, dated from the earliest of them. walk is
// snapshot.Walk with its directory bound.
func BuildHistory(walk func(func(snapshot.Snapshot) bool) error) ([]HistoryEntry, error) {
	var states []machineState
	err := walk(func(s snapshot.Snapshot) bool {
		st := reduce(s)
		if n := len(states); n > 0 && states[n-1].print == st.print {
			states[n-1].at = st.at
			return true
		}
		states = append(states, st)
		return len(states) <= historyLimit
	})
	if err != nil {
		return nil, err
	}
	var out []HistoryEntry
	for i := 0; i+1 < len(states); i++ {
		if e := diffStates(states[i+1], states[i]); len(e.Lines) > 0 || e.ExploitedMoved() {
			out = append(out, e)
		}
	}
	return out, nil
}

func diffStates(old, now machineState) HistoryEntry {
	e := HistoryEntry{When: now.at.Local().Format("Mon Jan 2, 3:04 PM"), ExploitedBefore: old.exploit, ExploitedNow: now.exploit}
	lines := map[string]*HistoryLine{}
	line := func(app string) *HistoryLine {
		l, ok := lines[app]
		if !ok {
			l = &HistoryLine{Name: strings.TrimSuffix(app, ".app")}
			lines[app] = l
		}
		return l
	}
	for app, v := range now.versions {
		was, had := old.versions[app]
		switch {
		case !had && now.advised[app]:
		case !had:
			l := line(app)
			l.What, l.To = "added", v
		case was != v && was != "" && v != "":
			l := line(app)
			l.From, l.To = was, v
		}
	}
	for app := range old.versions {
		if _, ok := now.versions[app]; !ok && !old.advised[app] {
			line(app).What = "removed"
		}
	}
	for k, app := range now.found {
		if _, ok := old.found[k]; !ok {
			line(app).New++
		}
	}
	for k, app := range old.found {
		if _, ok := now.found[k]; !ok {
			line(app).Closed++
		}
	}
	// Only between two scans that both read the jobs: against one that didn't, every job would look new.
	if old.jobs != nil && now.jobs != nil {
		for label := range now.jobs {
			if !old.jobs[label] {
				lines["\x00job "+label] = &HistoryLine{Name: label, What: "launchd job added"}
			}
		}
		for label := range old.jobs {
			if !now.jobs[label] {
				lines["\x00job "+label] = &HistoryLine{Name: label, What: "launchd job removed"}
			}
		}
	}
	for _, l := range lines {
		e.Lines = append(e.Lines, *l)
	}
	slices.SortFunc(e.Lines, func(a, b HistoryLine) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return e
}

// DemoHistory is made-up history to go with DemoRows.
func DemoHistory() []HistoryEntry {
	return []HistoryEntry{
		{When: "Tue Oct 1, 8:30 AM", ExploitedBefore: 2, ExploitedNow: 2, Lines: []HistoryLine{
			{Name: "com.example.helper.new", What: "launchd job added"},
			{Name: "Example Chat", From: "7.1.0", To: "7.1.2", Closed: 1},
			{Name: "Example Recorder", What: "removed", Closed: 1},
		}},
		{When: "Fri Sep 27, 6:00 AM", ExploitedBefore: 1, ExploitedNow: 2, Lines: []HistoryLine{
			{Name: "Example Chat", New: 1},
			{Name: "Example Mail", New: 2},
		}},
		{When: "Mon Sep 23, 6:00 AM", ExploitedBefore: 1, ExploitedNow: 1, Lines: []HistoryLine{
			{Name: "Example Editor", What: "added", To: "4.2.0"},
			{Name: "Example Notes", From: "1.1.4", To: "1.2.0", Closed: 6, New: 1},
			{Name: "exampletool", From: "2.5.3", To: "2.5.4", Closed: 2},
		}},
	}
}
