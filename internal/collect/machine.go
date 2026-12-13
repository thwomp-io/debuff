package collect

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// What follows reads how this machine is set up, apart from what is installed on it: what listens, the
// protections that are on, and what is set to start by itself. Each is one short command or a file read.
// Nothing here changes a setting.

// Listener is one process holding a listening TCP port.
type Listener struct {
	Command string // as the system names the process
	Path    string // its executable, when ps could say
	Address string // "*" or an address
	Port    int
	// Open: it accepts connections on every interface, so anything that can reach this machine can reach it.
	Open bool
}

// ParseListeners reads `lsof -nP -iTCP -sTCP:LISTEN -F pcn`: a p line starts a process, then a c line names it,
// then an n line per socket. One process often holds a port twice, once for each IP version.
func ParseListeners(out string) []Listener {
	var list []Listener
	seen := map[string]bool{}
	var pid, command string
	for _, line := range strings.Split(out, "\n") {
		if line == "" {
			continue
		}
		switch line[0] {
		case 'p':
			pid, command = line[1:], ""
		case 'c':
			command = line[1:]
		case 'n':
			at := strings.LastIndex(line, ":")
			if at < 2 {
				continue
			}
			port, err := strconv.Atoi(line[at+1:])
			if err != nil || port < 1 || port > 65535 {
				continue
			}
			addr := strings.Trim(line[1:at], "[]")
			key := command + "\x00" + addr + "\x00" + line[at+1:]
			if seen[key] {
				continue
			}
			seen[key] = true
			list = append(list, Listener{Command: command, Path: pid, Address: addr, Port: port, Open: openAddress(addr)})
		}
	}
	return list
}

// openAddress: the wildcard address of either IP version.
func openAddress(addr string) bool { return addr == "*" || addr == "::" || addr == "0.0.0.0" }

// Listeners lists what is listening. Sockets held by another user's process, the system's own among them,
// aren't visible without root, so this is this user's processes.
func Listeners(ctx context.Context) ([]Listener, error) {
	// #nosec G204 -- fixed arguments
	out, err := exec.CommandContext(ctx, "/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn").Output()
	if err != nil && len(out) == 0 {
		return nil, fmt.Errorf("lsof: %w", err)
	}
	list := ParseListeners(string(out))
	paths := map[string]string{}
	for i := range list {
		pid := list[i].Path
		p, ok := paths[pid]
		if !ok {
			if _, err := strconv.Atoi(pid); err == nil {
				// #nosec G204 -- a fixed tool, given a process id that was just checked to be a number
				if b, err := exec.CommandContext(ctx, "/bin/ps", "-p", pid, "-o", "comm=").Output(); err == nil {
					p = strings.TrimSpace(string(b))
				}
			}
			paths[pid] = p
		}
		list[i].Path = p
	}
	slices.SortFunc(list, func(a, b Listener) int {
		if a.Open != b.Open {
			if a.Open {
				return -1
			}
			return 1
		}
		if n := strings.Compare(strings.ToLower(a.Command), strings.ToLower(b.Command)); n != 0 {
			return n
		}
		return a.Port - b.Port
	})
	return list, nil
}

// Check states.
const (
	CheckOK        = "ok"
	CheckAttention = "attention" // a protection is off
	CheckNote      = "note"      // a fact worth seeing that isn't a fault
	CheckUnknown   = "unknown"   // couldn't be read, which must not read as fine
)

// Check is one setting and how it stands.
type Check struct {
	Name, State, Value, Detail string
}

func run(ctx context.Context, name string, args ...string) string {
	// #nosec G204 -- every caller passes a fixed tool and fixed arguments
	out, _ := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(out)
}

// onOff makes a check from a tool's answer: on when it contains on, off when it contains off, unknown otherwise.
func onOff(name, answer, on, off, offDetail string) Check {
	switch {
	case strings.Contains(answer, on):
		return Check{Name: name, State: CheckOK, Value: "On"}
	case strings.Contains(answer, off):
		return Check{Name: name, State: CheckAttention, Value: "Off", Detail: offDetail}
	}
	return Check{Name: name, State: CheckUnknown, Value: "Couldn't tell"}
}

var bootSec = regexp.MustCompile(`sec = (\d+)`)

// ParseBoot reads `sysctl -n kern.boottime`.
func ParseBoot(out string) (time.Time, bool) {
	m := bootSec.FindStringSubmatch(out)
	if m == nil {
		return time.Time{}, false
	}
	sec, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || sec <= 0 {
		return time.Time{}, false
	}
	return time.Unix(sec, 0), true
}

// A restart is what finishes most system updates and clears every process still running an old binary.
const longUptime = 30 * 24 * time.Hour

func uptimeCheck(boot time.Time, ok bool, now time.Time) Check {
	c := Check{Name: "Up since", State: CheckUnknown, Value: "Couldn't tell"}
	if !ok || boot.After(now) {
		return c
	}
	days := int(now.Sub(boot).Hours() / 24)
	c.State, c.Value = CheckOK, fmt.Sprintf("%s (%d days)", boot.Local().Format("Jan 2"), days)
	if days == 1 {
		c.Value = boot.Local().Format("Jan 2") + " (1 day)"
	}
	if now.Sub(boot) > longUptime {
		c.State, c.Detail = CheckNote, "Processes started before an update still run the old code until a restart."
	}
	return c
}

// Posture reads the protections and a few facts about the system. A setting that can't be read is reported
// as unknown, never as on.
func Posture(ctx context.Context, now time.Time) []Check {
	checks := []Check{
		{Name: "macOS", State: CheckOK, Value: strings.TrimSpace(run(ctx, "/usr/bin/sw_vers", "-productVersion"))},
		onOff("Disk encryption (FileVault)", run(ctx, "/usr/bin/fdesetup", "status"), "FileVault is On", "FileVault is Off",
			"Anyone holding this machine can read its disk."),
		onOff("System Integrity Protection", run(ctx, "/usr/bin/csrutil", "status"), "status: enabled", "status: disabled",
			"System files can be changed by anything running as root."),
		onOff("Gatekeeper", run(ctx, "/usr/sbin/spctl", "--status"), "assessments enabled", "assessments disabled",
			"Apps from anywhere open without a check."),
		onOff("Firewall", run(ctx, "/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"), "is enabled", "is disabled",
			"Nothing filters incoming connections."),
		onOff("Automatic security responses", run(ctx, "/usr/bin/defaults", "read", "/Library/Preferences/com.apple.SoftwareUpdate", "CriticalUpdateInstall"), "1", "0",
			"Apple's background security fixes wait for a manual update."),
		onOff("Automatic macOS updates", run(ctx, "/usr/bin/defaults", "read", "/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticallyInstallMacOSUpdates"), "1", "0",
			"System updates install only when started by hand."),
	}
	if checks[0].Value == "" {
		checks[0].State, checks[0].Value = CheckUnknown, "Couldn't tell"
	}
	x := strings.TrimSpace(run(ctx, "/usr/bin/defaults", "read", "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info", "CFBundleShortVersionString"))
	if _, err := strconv.Atoi(x); err == nil {
		checks = append(checks, Check{Name: "Malware definitions (XProtect)", State: CheckOK, Value: "Version " + x})
	} else {
		checks = append(checks, Check{Name: "Malware definitions (XProtect)", State: CheckUnknown, Value: "Couldn't tell"})
	}
	ssh := Check{Name: "Remote Login (SSH)", State: CheckOK, Value: "Off"}
	if strings.Contains(run(ctx, "/bin/launchctl", "print-disabled", "system"), `"com.openssh.sshd" => enabled`) {
		ssh.State, ssh.Value, ssh.Detail = CheckNote, "On", "This machine accepts SSH sign-ins."
	}
	checks = append(checks, ssh)
	boot, ok := ParseBoot(run(ctx, "/usr/sbin/sysctl", "-n", "kern.boottime"))
	return append(checks, uptimeCheck(boot, ok, now))
}

// Job kinds: where its definition lives, which is also who it runs as.
const (
	JobUserAgent    = "user agent"    // ~/Library/LaunchAgents: runs as this user
	JobSystemAgent  = "system agent"  // /Library/LaunchAgents: runs as whoever signs in
	JobSystemDaemon = "system daemon" // /Library/LaunchDaemons: runs as root
)

// Job is something launchd is set to start by itself: the way software, wanted or not, stays on a machine.
type Job struct {
	Label, Kind, Program string
	// Loaded, Running and LastExit come from launchd and only for this user's own jobs. Known says whether they
	// were read at all: a system daemon's state isn't visible without root.
	Known, Loaded, Running bool
	LastExit               int
}

// Failed: it isn't running and its last run ended badly. A running service's last exit is from the run
// before, usually the signal that restarted it.
func (j Job) Failed() bool { return j.Known && j.Loaded && !j.Running && j.LastExit != 0 }

type serviceState struct {
	running bool
	exit    int
}

var serviceLine = regexp.MustCompile(`^\s+(\d+)\s+(\S+)\s+(.+)$`)

// ParseServices reads the services table of `launchctl print gui/<uid>`: pid, last exit status, label.
func ParseServices(out string) map[string]serviceState {
	states := map[string]serviceState{}
	in := false
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(strings.TrimSpace(line), "services = {"):
			in = true
			continue
		case in && strings.TrimSpace(line) == "}":
			return states
		case !in:
			continue
		}
		m := serviceLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		st := serviceState{running: m[1] != "0"}
		st.exit, _ = strconv.Atoi(m[2]) // "-" and the like mean none recorded
		states[strings.TrimSpace(m[3])] = st
	}
	return states
}

func plistString(ctx context.Context, path string, keys ...string) string {
	for _, k := range keys {
		// #nosec G204 -- a fixed tool and fixed keys, given a file found in a launchd folder
		out, err := exec.CommandContext(ctx, "/usr/bin/plutil", "-extract", k, "raw", "-o", "-", path).Output()
		if err == nil {
			if s := strings.TrimSpace(string(out)); s != "" {
				return s
			}
		}
	}
	return ""
}

// Jobs lists the launchd jobs that didn't come with the system: this user's agents, and the agents and
// daemons other software installed for every user. home is the user's home directory.
func Jobs(ctx context.Context, home string) ([]Job, error) {
	states := ParseServices(run(ctx, "/bin/launchctl", "print", "gui/"+strconv.Itoa(os.Getuid())))
	var jobs []Job
	for _, dir := range []struct{ path, kind string }{
		{filepath.Join(home, "Library/LaunchAgents"), JobUserAgent},
		{"/Library/LaunchAgents", JobSystemAgent},
		{"/Library/LaunchDaemons", JobSystemDaemon},
	} {
		names, err := filepath.Glob(filepath.Join(dir.path, "*.plist"))
		if err != nil {
			return nil, err
		}
		for _, name := range names {
			j := Job{Kind: dir.kind, Label: plistString(ctx, name, "Label"), Program: plistString(ctx, name, "Program", "ProgramArguments.0")}
			if j.Label == "" {
				j.Label = strings.TrimSuffix(filepath.Base(name), ".plist")
			}
			if dir.kind != JobSystemDaemon {
				j.Known = len(states) > 0
				if st, ok := states[j.Label]; ok {
					j.Loaded, j.Running, j.LastExit = true, st.running, st.exit
				}
			}
			jobs = append(jobs, j)
		}
	}
	slices.SortFunc(jobs, func(a, b Job) int {
		if a.Kind != b.Kind {
			return strings.Compare(a.Kind, b.Kind)
		}
		return strings.Compare(strings.ToLower(a.Label), strings.ToLower(b.Label))
	})
	return jobs, nil
}
