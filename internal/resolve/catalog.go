package resolve

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/thwomp-io/debuff/internal/fetch"
)

// The catalog is one shared file every Homebrew user reads, so asking it tells no vendor which apps are
// here, and it names versions for apps that weren't installed through Homebrew.
const catalogURL = "https://formulae.brew.sh/api/cask.json"

// Long enough to spare the server on repeat rescans, short enough that "latest" stays close to true.
const catalogTTL = 6 * time.Hour

var plainVersion = regexp.MustCompile(`^\d+(\.\d+)*$`)

// Catalog maps an app bundle's name to the latest version Homebrew lists for it.
type Catalog struct {
	latest  map[string]string
	byCask  map[string]string
	caskOf  map[string]string // app bundle name → the one stable cask that installs it
	appOnly map[string]bool   // cask → it installs an app and nothing that needs a password or a script
}

// LoadCatalog fetches the catalog through the cache.
func LoadCatalog(ctx context.Context, c *fetch.Client) (Catalog, fetch.Result, error) {
	r, err := c.Cached(ctx, "homebrew/cask.json", catalogTTL, catalogURL)
	if err != nil {
		return Catalog{}, r, err
	}
	cat, err := ParseCatalog(r.Body)
	return cat, r, err
}

// ParseCatalog reads the catalog, which is untrusted. An app listed by more than one stable cask, or at a
// version that can't be compared, is left out: that makes it unknown, never a wrong answer. Variants such as
// foo@beta aren't what's installed from the stable channel, so they don't count.
func ParseCatalog(b []byte) (Catalog, error) {
	var casks []struct {
		Token     string            `json:"token"`
		Version   string            `json:"version"`
		Artifacts []json.RawMessage `json:"artifacts"`
	}
	if err := json.Unmarshal(b, &casks); err != nil {
		return Catalog{}, err
	}
	cat := Catalog{
		latest: map[string]string{}, byCask: map[string]string{},
		caskOf: map[string]string{}, appOnly: map[string]bool{},
	}
	seen := map[string]int{}
	for _, c := range casks {
		if strings.Contains(c.Token, "@") {
			continue
		}
		version, _, _ := strings.Cut(c.Version, ",") // version,build
		if plainVersion.MatchString(version) {
			cat.byCask[c.Token] = version
		}
		cat.appOnly[c.Token] = onlyAnApp(c.Artifacts)
		for _, name := range appNames(c.Artifacts) {
			seen[name]++
			cat.caskOf[name] = c.Token
			if plainVersion.MatchString(version) {
				cat.latest[name] = version
			}
		}
	}
	for name, n := range seen {
		if n > 1 {
			delete(cat.latest, name)
			delete(cat.caskOf, name)
		}
	}
	return cat, nil
}

// appNames reads the app artifacts. An entry is a bundle name, optionally followed by {"target": "Other.app"},
// which is the name it's actually installed under.
func appNames(artifacts []json.RawMessage) []string {
	var out []string
	for _, raw := range artifacts {
		var a struct {
			App []json.RawMessage `json:"app"`
		}
		if json.Unmarshal(raw, &a) != nil {
			continue
		}
		for _, entry := range a.App {
			var name string
			if json.Unmarshal(entry, &name) == nil {
				out = append(out, name)
				continue
			}
			var opts struct {
				Target string `json:"target"`
			}
			if json.Unmarshal(entry, &opts) == nil && opts.Target != "" && len(out) > 0 {
				out[len(out)-1] = opts.Target
			}
		}
	}
	return out
}

// The artifact kinds a cask can carry and still be replaced by moving one bundle: the app, a link to a binary
// inside it, and the list of leftovers a full removal would delete. Anything else (a package, an installer
// script, an uninstall step, a system extension) can ask for a password or quit things, so it is not on the list.
// "target" is not a kind: the catalog writes it beside "app" or "binary" to give the name to install under.
var bundleOnlyArtifacts = map[string]bool{"app": true, "binary": true, "zap": true, "target": true}

func onlyAnApp(artifacts []json.RawMessage) bool {
	hasApp := false
	for _, raw := range artifacts {
		var a map[string]json.RawMessage
		if json.Unmarshal(raw, &a) != nil {
			return false
		}
		for kind := range a {
			if !bundleOnlyArtifacts[kind] {
				return false
			}
			hasApp = hasApp || kind == "app"
		}
	}
	return hasApp
}

// CaskFor names the cask that installs an app, and says whether that cask installs nothing but the app. Empty
// when no single stable cask does.
func (c Catalog) CaskFor(app string) (token string, appOnly bool) {
	token = c.caskOf[app]
	return token, token != "" && c.appOnly[token]
}

// Update states.
const (
	UpdateAvailable = "available"
	UpdateCurrent   = "current"
)

// UpdateFromCask is Update for an app the registry ties to a cask, which covers casks that install through a
// package and so name no app. parts limits the comparison to that many leading parts of each version, for
// vendors whose build numbers don't line up with the catalog's; zero compares them all.
func (c Catalog) UpdateFromCask(cask, installed string, parts int) (latest, state string) {
	latest, ok := c.byCask[cask]
	if !ok || !plainVersion.MatchString(installed) {
		return "", ""
	}
	if parts > 0 {
		latest, installed = firstParts(latest, parts), firstParts(installed, parts)
	}
	if CompareVersions(installed, latest) < 0 {
		return latest, UpdateAvailable
	}
	return latest, UpdateCurrent
}

func firstParts(v string, n int) string {
	p := strings.Split(v, ".")
	if len(p) > n {
		p = p[:n]
	}
	return strings.Join(p, ".")
}

// Update compares an installed version with the catalog. It returns the listed version and a state, with no
// state when either can't be compared. Being ahead of the catalog counts as current: it can lag a vendor.
func (c Catalog) Update(app, installed string) (latest, state string) {
	latest, ok := c.latest[app]
	if !ok || !plainVersion.MatchString(installed) {
		return "", ""
	}
	if CompareVersions(installed, latest) < 0 {
		return latest, UpdateAvailable
	}
	return latest, UpdateCurrent
}
