package server

import (
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thwomp-io/debuff/internal/resolve"
)

// An app in two layers: its own updater brought the code to 1.1, and the bundle it runs in is still 1.0.
func layersFixture() View {
	split := AppFacts{
		Kind: kindElectron, Version: "1.0", CodeVersion: "1.1", Latest: "1.1", Update: resolve.UpdateCurrent,
		Stack: "40.0.0", Path: "/Applications/Split.app",
	}
	managed := split
	managed.Path, managed.Cask = "/Applications/Managed.app", "managed"
	whole := AppFacts{Kind: kindElectron, Version: "1.1", Latest: "1.1", Update: resolve.UpdateCurrent, Path: "/Applications/Whole.app"}
	codeBehind := AppFacts{
		Kind: kindElectron, Version: "1.0", CodeVersion: "1.05", Latest: "1.1", Update: resolve.UpdateAvailable,
		Path: "/Applications/Lagging.app",
	}
	return View{
		Scanned: true, ScannedAt: time.Now(),
		Apps: map[string]AppFacts{"Split.app": split, "Managed.app": managed, "Whole.app": whole, "Lagging.app": codeBehind},
		Rows: []Row{{App: "Split.app", CVE: "CVE-1", Severity: "High", KEV: true}},
	}
}

func rowFor(t *testing.T, v View, app string) UpdateRow {
	t.Helper()
	rows := updateRows(v)
	i := slices.IndexFunc(rows, func(u UpdateRow) bool { return u.App == app })
	if i < 0 {
		t.Fatalf("%s is not listed", app)
	}
	return rows[i]
}

func TestAnAppIsJudgedByItsCodeAndItsInstallerSeparately(t *testing.T) {
	v := layersFixture()
	if f := v.Apps["Split.app"]; f.Shown() != "1.1" || !f.InstallerBehind() {
		t.Fatalf("%+v", f)
	}
	if f := v.Apps["Whole.app"]; f.Shown() != "1.1" || f.InstallerBehind() {
		t.Fatalf("an app in one piece has no installer to fall behind: %+v", f)
	}
	// its code still has an update: that is an ordinary update, not an installer one
	if f := v.Apps["Lagging.app"]; f.InstallerBehind() {
		t.Fatalf("%+v", f)
	}
	var listed []string
	for _, u := range updateRows(v) {
		listed = append(listed, u.App)
	}
	slices.Sort(listed)
	if !slices.Equal(listed, []string{"Lagging.app", "Managed.app", "Split.app"}) {
		t.Fatalf("%v", listed)
	}
}

func TestAnInstallerRowSaysWhatTheAppsOwnUpdaterCantDo(t *testing.T) {
	v := layersFixture()
	loose := rowFor(t, v, "Split.app")
	if loose.Installed != "1.0" || loose.Latest != "1.1" || loose.Exploited != 1 {
		t.Fatalf("%+v", loose)
	}
	if !strings.Contains(loose.How, "current (v1.1)") || !strings.Contains(loose.How, "never replaces") ||
		!strings.Contains(loose.How, "from its vendor") {
		t.Fatalf("%q", loose.How)
	}
	// nothing on this machine can replace it, so there is nothing to press: opening the app would only show
	// an updater that says it is up to date
	if loose.Button != "" || loose.Cask != "" || loose.Open != "" || loose.Primary() {
		t.Fatalf("%+v", loose)
	}
	if lagging := rowFor(t, v, "Lagging.app"); lagging.Installed != "1.05" || lagging.Open == "" {
		t.Fatalf("an app whose code is behind updates from the version it runs, in the app: %+v", lagging)
	}
	managed := rowFor(t, v, "Managed.app")
	if managed.Cask != "managed" || managed.Button != "Update" || !managed.Primary() || managed.Open != "" ||
		!strings.Contains(managed.How, "Homebrew replaces") || !strings.Contains(managed.How, "Quit the app first") {
		t.Fatalf("%+v", managed)
	}
}

func TestPressingACaskRowReplacesTheBundleTheScanFoundThenRescans(t *testing.T) {
	p := &presses{}
	h := harnessFor(p, layersFixture())
	pressRow(t, h, ownOrigin, testToken, url.Values{"row": {"Managed.app"}}.Encode())
	p.waitFor(t, func() bool { return len(p.casked) == 1 && p.scans == 1 })
	if p.casked[0] != "managed /Applications/Managed.app" || len(p.upgraded)+len(p.opened) != 0 {
		t.Fatalf("%+v", p)
	}
}

// From the attacker's side: the token and the path come from the scan. A request can name a row and nothing else.
func TestARequestCantChooseACaskOrAPath(t *testing.T) {
	p := &presses{}
	h := harnessFor(p, layersFixture())
	for _, form := range []url.Values{
		{"row": {"Split.app"}}, // listed, but nothing may replace it
		{"row": {"Whole.app"}}, // not listed
		{"row": {"managed"}},   // a cask's name is not a row
		{"cask": {"evil"}, "row": {"Whole.app"}, "app": {"/tmp/evil.app"}},
		{"cask": {"managed"}, "path": {"/tmp/evil.app"}},
	} {
		pressRow(t, h, ownOrigin, testToken, form.Encode())
	}
	if len(p.casked)+len(p.upgraded)+len(p.opened) != 0 {
		t.Fatalf("%+v", p)
	}
}

func TestACaskRowIsNotPartOfUpdateAll(t *testing.T) {
	p := &presses{}
	h := harnessFor(p, layersFixture())
	pressRow(t, h, ownOrigin, testToken, url.Values{"all": {"1"}}.Encode())
	if len(p.casked)+len(p.upgraded) != 0 {
		t.Fatalf("replacing an app takes its own press: %+v", p)
	}
}

func TestAFailedCaskUpdateSaysWhy(t *testing.T) {
	p := &presses{upErr: errString("Managed is open. Quit it, then press Update again")}
	h := harnessFor(p, layersFixture())
	pressRow(t, h, ownOrigin, testToken, url.Values{"row": {"Managed.app"}}.Encode())
	p.waitFor(t, func() bool { return len(p.casked) == 1 && p.scans == 1 })
	if page := getPage(t, h); !strings.Contains(page, "brew upgrade --cask managed failed") || !strings.Contains(page, "Quit it") {
		t.Fatal("the page should say the cask update failed and why")
	}
}

func TestTheCardShowsTheCodeVersionAndNamesTheInstaller(t *testing.T) {
	page := getPage(t, harnessFor(&presses{}, layersFixture()))
	if !strings.Contains(page, `>Installer</span>`) || !strings.Contains(page, "<td class=\"mono\">1.0") {
		t.Fatal("the card should name the older installer")
	}
}

type errString string

func (e errString) Error() string { return string(e) }
