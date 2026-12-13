package server

import (
	"fmt"
	"slices"
	"strings"

	"github.com/thwomp-io/debuff/internal/snapshot"
)

const machineView = "machine"

// The states a setting can be in, as the scan records them.
const (
	checkAttention = "attention"
	checkNote      = "note"
	checkUnknown   = "unknown"
)

// CheckRow is one setting on the page.
type CheckRow struct {
	snapshot.Check
}

// Attention: a protection is off.
func (c CheckRow) Attention() bool { return c.State == checkAttention }

// Quiet: it couldn't be read, which is said and never shown as on.
func (c CheckRow) Quiet() bool { return c.State == checkUnknown }

// Label is the setting's name in the Protections grid.
func (c CheckRow) Label() string {
	if name := map[string]string{
		"Disk encryption (FileVault)":    "FileVault",
		"Automatic security responses":   "Security responses",
		"Malware definitions (XProtect)": "XProtect",
	}[c.Name]; name != "" {
		return name
	}
	return c.Name
}

// Shown is the setting's value as the grid prints it.
func (c CheckRow) Shown() string {
	if c.Value == "Couldn't tell" {
		return "Unknown"
	}
	return strings.TrimPrefix(c.Value, "Version ")
}

// JobRow is one launchd job on the page.
type JobRow struct {
	snapshot.Job
	// New: it wasn't there at the last scan that found something different.
	New bool
}

// State says how the job stands, in words.
func (j JobRow) State() string {
	switch {
	case !j.Known:
		return "State not readable without root"
	case !j.Loaded:
		return "Not loaded"
	case j.Running:
		return "Running"
	case j.Failed:
		return fmt.Sprintf("Last run failed (exit %d)", j.LastExit)
	}
	return "Idle, last run ended normally"
}

// Owner groups jobs by who put them there, read from the label: the vendor in a reverse-domain name, Homebrew
// for its services. A label with no such shape is grouped by its own first word.
func (j JobRow) Owner() string {
	parts := strings.Split(j.Label, ".")
	switch {
	case parts[0] == "homebrew":
		return "Homebrew"
	case len(parts) >= 2 && len(parts[0]) <= 5 && strings.ToLower(parts[0]) == parts[0] && !strings.Contains(parts[0], " "):
		return strings.ToUpper(parts[1][:min(1, len(parts[1]))]) + parts[1][min(1, len(parts[1])):]
	}
	first, _, _ := strings.Cut(j.Label, " ")
	return first
}

// StateWord is the job's state in the State column.
func (j JobRow) StateWord() string {
	switch {
	case !j.Known:
		return "Root only"
	case !j.Loaded:
		return "Not loaded"
	case j.Running:
		return "Running"
	case j.Failed:
		return "Failing"
	}
	return "Idle"
}

// Exit is its last exit status, when it has one to show.
func (j JobRow) Exit() string {
	if !j.Known || !j.Loaded || j.Running {
		return ""
	}
	return fmt.Sprint(j.LastExit)
}

// Where is the folder that defines it, which is also who it runs as.
func (j JobRow) Where() string {
	switch j.Kind {
	case "user agent":
		return "This user"
	case "system agent":
		return "Every user"
	case "system daemon":
		return "Root"
	}
	return j.Kind
}

// ListenerRow is one listening port on the page.
type ListenerRow struct {
	snapshot.Listener
}

// Name is what to call the process. Some programs name their process after their version; then the file
// it runs from says more.
func (l ListenerRow) Name() string {
	if l.Command != "" && l.Command[0] >= '0' && l.Command[0] <= '9' && l.Path != "" {
		return l.Path[strings.LastIndex(l.Path, "/")+1:]
	}
	return l.Command
}

// Reach says who can connect, in the "Reachable from" column.
func (l ListenerRow) Reach() string {
	switch {
	case l.Open:
		return "Any network"
	case l.Local():
		return "This Mac"
	}
	return "One interface"
}

// Local: only this machine can connect.
func (l ListenerRow) Local() bool { return strings.HasPrefix(l.Address, "127.") || l.Address == "::1" }

// reachRank orders the ports table: what anything can reach first.
func (l ListenerRow) reachRank() int {
	switch {
	case l.Open:
		return 0
	case l.Local():
		return 2
	}
	return 1
}

// MachinePage is how the machine is set up: the newest scan's reading of it.
type MachinePage struct {
	Checks     []CheckRow // the Protections grid; the OS and uptime go beside the page title instead
	OS, Uptime string
	Listeners  []ListenerRow
	Jobs       []JobRow
	Open       int    // listeners on every interface
	NewSince   string // the scan new jobs are measured from; empty when there's none to compare
	// Attention counts what on this page is worth a look: a protection off, a job that failed, a job that is new.
	Attention int
}

// machinePage builds the page. Nil when the scan didn't read the machine, so the page says that instead of
// showing empty lists.
func machinePage(v View) *MachinePage {
	if v.Machine == nil {
		return nil
	}
	p := &MachinePage{}
	for _, l := range v.Machine.Listeners {
		p.Listeners = append(p.Listeners, ListenerRow{l})
		if l.Open {
			p.Open++
		}
	}
	for _, c := range v.Machine.Checks {
		row := CheckRow{c}
		// A firewall that is off matters as much as what it would have filtered.
		if c.Name == "Firewall" && row.Attention() {
			switch p.Open {
			case 0:
				row.State, row.Detail = checkNote, "Off, and nothing here listens on every interface."
			case 1:
				row.Detail = "Off, and 1 service here listens on every interface."
			default:
				row.Detail = fmt.Sprintf("Off, and %d services here listen on every interface.", p.Open)
			}
		}
		if row.Attention() {
			p.Attention++
		}
		switch c.Name {
		case "macOS":
			p.OS = c.Value
			continue
		case "Up since":
			p.Uptime = c.Value
			continue
		}
		p.Checks = append(p.Checks, row)
	}
	var before map[string]bool
	if v.Previous != nil && v.Previous.Jobs != nil {
		before = v.Previous.Jobs
		p.NewSince = v.Previous.ScannedAt.Local().Format("Jan 2, 3:04 PM")
	}
	for _, j := range v.Machine.Jobs {
		row := JobRow{Job: j, New: before != nil && !before[j.Label]}
		if row.New || j.Failed {
			p.Attention++
		}
		p.Jobs = append(p.Jobs, row)
	}
	slices.SortStableFunc(p.Listeners, func(a, b ListenerRow) int {
		if a.reachRank() != b.reachRank() {
			return a.reachRank() - b.reachRank()
		}
		return a.Port - b.Port
	})
	slices.SortStableFunc(p.Jobs, func(a, b JobRow) int {
		switch {
		case a.Failed != b.Failed:
			if a.Failed {
				return -1
			}
			return 1
		case a.New != b.New:
			if a.New {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Label, b.Label)
	})
	return p
}

// Summary sits beside the page's title: the macOS version and how long since a restart.
func (p *MachinePage) Summary() string {
	if p == nil {
		return ""
	}
	var parts []string
	if p.OS != "" {
		parts = append(parts, "macOS "+p.OS)
	}
	if p.Uptime != "" {
		up := p.Uptime
		// "Aug 19 (43 days)" reads as "up 43 days"; the date alone says less.
		if _, days, ok := strings.Cut(strings.TrimSuffix(up, ")"), "("); ok {
			up = days
		}
		parts = append(parts, "up "+up)
	}
	return strings.Join(parts, ", ")
}

// jobSet names a scan's jobs, for telling which are new. Nil when the scan didn't read them: every job would
// then look new.
func jobSet(m *snapshot.Machine) map[string]bool {
	if m == nil {
		return nil
	}
	out := map[string]bool{}
	for _, j := range m.Jobs {
		out[j.Label] = true
	}
	return out
}

// DemoMachine is a made-up machine to go with DemoRows.
func DemoMachine() *snapshot.Machine {
	return &snapshot.Machine{
		Checks: []snapshot.Check{
			{Name: "macOS", State: "ok", Value: "12.0"},
			{Name: "Disk encryption (FileVault)", State: "ok", Value: "On"},
			{Name: "System Integrity Protection", State: "ok", Value: "On"},
			{Name: "Gatekeeper", State: "ok", Value: "On"},
			{Name: "Firewall", State: "attention", Value: "Off", Detail: "Nothing filters incoming connections."},
			{Name: "Automatic security responses", State: "ok", Value: "On"},
			{Name: "Automatic macOS updates", State: "attention", Value: "Off", Detail: "System updates install only when started by hand."},
			{Name: "Malware definitions (XProtect)", State: "ok", Value: "Version 5000"},
			{Name: "Remote Login (SSH)", State: "note", Value: "On", Detail: "This machine accepts SSH sign-ins."},
			{Name: "Up since", State: "note", Value: "Aug 19 (43 days)", Detail: "Processes started before an update still run the old code until a restart."},
		},
		Listeners: []snapshot.Listener{
			{Command: "examplesync", Path: "/Applications/Example Sync.app/Contents/MacOS/examplesync", Address: "*", Port: 8384, Open: true},
			{Command: "exampledb", Path: "/opt/homebrew/bin/exampledb", Address: "*", Port: 5432, Open: true},
			{Command: "debuff", Path: "/usr/local/bin/debuff", Address: "127.0.0.1", Port: 8737},
			{Command: "Example Notes", Path: "/Applications/Example Notes.app/Contents/MacOS/Example Notes", Address: "127.0.0.1", Port: 49200},
			{Command: "exampled", Path: "/usr/local/bin/exampled", Address: "192.168.1.20", Port: 9090},
		},
		Jobs: []snapshot.Job{
			{Label: "com.example.sync.agent", Kind: "system agent", Program: "/Applications/Example Sync.app/Contents/MacOS/agent", Known: true, Loaded: true, Running: true},
			{Label: "com.example.updater.helper", Kind: "system daemon", Program: "/Library/PrivilegedHelperTools/com.example.updater.helper"},
			{Label: "com.example.backup", Kind: "user agent", Program: "/usr/local/bin/examplebackup", Known: true, Loaded: true, Failed: true, LastExit: 78},
			{Label: "com.example.helper.new", Kind: "user agent", Program: "/Library/Application Support/Example/helper", Known: true, Loaded: true, Running: true},
			{Label: "homebrew.example.exampledb", Kind: "user agent", Program: "/opt/homebrew/opt/exampledb/bin/exampledb", Known: true, Loaded: true, Running: true},
			{Label: "local.debuff.scan", Kind: "user agent", Program: "/usr/local/bin/debuff", Known: true, Loaded: true},
			{Label: "local.debuff.serve", Kind: "user agent", Program: "/usr/local/bin/debuff", Known: true, Loaded: true, Running: true},
			{Label: "org.example.old", Kind: "user agent", Program: "/usr/local/bin/old", Known: true},
		},
	}
}

// demoPreviousJobs is the demo machine's jobs at its earlier scan: all but the one shown as new.
func demoPreviousJobs() map[string]bool {
	out := jobSet(DemoMachine())
	delete(out, "com.example.helper.new")
	return out
}
