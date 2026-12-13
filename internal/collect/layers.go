package collect

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

// Some Electron apps update in two layers. The bundle under /Applications (the vendor's "installer") carries
// Electron, and so Chromium. The app's own code is an archive the app downloads into its support folder and loads
// in place of the copy in the bundle. Its in-app updater replaces only that archive, so the bundle's version
// stops moving while the app reports a newer one. Read alone, the bundle then says "out of date" about an app
// that is current, and its Electron goes on aging with nothing to say so.

// A code archive the app fetched for itself: <name>-<version>.asar.
var codeArchive = regexp.MustCompile(`^[A-Za-z0-9._]+-(\d+(?:\.\d+)+)\.asar$`)

// CodeVersion is the version of the newest code archive an app has downloaded for itself, when that is newer
// than its bundle; otherwise empty. home is the user's home directory. The support folder is looked for under
// the app's name, as written and in lower case: there is no record tying a bundle to its folder, so an app
// that names its folder differently reads as having no second layer, which is the safe answer.
func CodeVersion(home, app, bundleVersion string) string {
	name := strings.TrimSuffix(app, ".app")
	best := ""
	for _, dir := range []string{name, strings.ToLower(name)} {
		entries, err := os.ReadDir(filepath.Join(home, "Library", "Application Support", dir))
		if err != nil {
			continue
		}
		for _, e := range entries {
			m := codeArchive.FindStringSubmatch(e.Name())
			if m == nil || !e.Type().IsRegular() {
				continue
			}
			if best == "" || compareDotted(m[1], best) > 0 {
				best = m[1]
			}
		}
	}
	if best == "" || bundleVersion == "" || compareDotted(best, bundleVersion) <= 0 {
		return ""
	}
	return best
}

// compareDotted orders two dotted versions numerically, part by part. A part that isn't a number counts as zero.
func compareDotted(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// CaskToken is what a Homebrew cask may be called. It can't start with a dash, so it can't read as a flag.
var CaskToken = regexp.MustCompile(`^[a-z0-9][a-z0-9.+_-]*$`)

// InstalledCasks names the casks Homebrew installed here, read from its own folder without running it. An app
// that was dragged into /Applications is not among them even when a cask of the same name exists.
func InstalledCasks() map[string]bool {
	out := map[string]bool{}
	brew := BrewPath()
	if brew == "" {
		return out
	}
	entries, err := os.ReadDir(filepath.Join(filepath.Dir(filepath.Dir(brew)), "Caskroom"))
	if err != nil {
		return out
	}
	for _, e := range entries {
		if e.IsDir() && CaskToken.MatchString(e.Name()) {
			out[e.Name()] = true
		}
	}
	return out
}

// OwnedByUser says whether the current user owns path, so replacing it needs no password.
func OwnedByUser(path string) bool {
	fi, err := os.Stat(path)
	if err != nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}

// IsRunning says whether a process is running from inside the bundle at app, asked now rather than read from
// the last scan.
func IsRunning(ctx context.Context, app string) bool {
	ps, err := exec.CommandContext(ctx, "/bin/ps", "-axo", "command").Output()
	if err != nil {
		return true // can't tell: treat it as running, which refuses the replace
	}
	return strings.Contains(string(ps), app+"/")
}
