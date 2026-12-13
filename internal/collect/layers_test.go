package collect

import (
	"os"
	"path/filepath"
	"testing"
)

func support(t *testing.T, home, dir string, files ...string) {
	t.Helper()
	d := filepath.Join(home, "Library", "Application Support", dir)
	if err := os.MkdirAll(d, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(d, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCodeVersionIsTheNewestArchiveAndOnlyWhenAheadOfTheBundle(t *testing.T) {
	home := t.TempDir()
	support(t, home, "notes", "notes-1.9.2.asar", "notes-1.10.0.asar", "notes.json", "notes-2.0.0.asar.tmp", "cache-9.9.9.dat")
	support(t, home, "Exact", "Exact-3.1.asar")
	support(t, home, "empty")
	if err := os.Mkdir(filepath.Join(home, "Library", "Application Support", "notes", "notes-9.0.0.asar"), 0o750); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ app, bundle, want string }{
		{"Notes.app", "1.9.0", "1.10.0"}, // numeric, not text, order; the folder is the name in lower case
		{"Notes.app", "1.10.0", ""},      // the bundle already is that version: one layer, as far as anyone can tell
		{"Notes.app", "2.0.0", ""},       // a fresh installer over an old archive
		{"Notes.app", "", ""},            // nothing to compare with
		{"Exact.app", "3.0", "3.1"},
		{"Empty.app", "1.0", ""},
		{"Missing.app", "1.0", ""},
	} {
		if got := CodeVersion(home, c.app, c.bundle); got != c.want {
			t.Errorf("%s at %s: got %q, want %q", c.app, c.bundle, got, c.want)
		}
	}
}

func TestOwnedByUser(t *testing.T) {
	mine := filepath.Join(t.TempDir(), "Mine.app")
	if err := os.Mkdir(mine, 0o750); err != nil {
		t.Fatal(err)
	}
	if !OwnedByUser(mine) || OwnedByUser(filepath.Join(mine, "missing")) {
		t.Fatal("owned means it exists and this user owns it")
	}
	if os.Getuid() != 0 && OwnedByUser("/usr/bin") {
		t.Fatal("/usr/bin is root's")
	}
}

func TestCaskTokenCantReadAsAFlag(t *testing.T) {
	for token, want := range map[string]bool{
		"notes": true, "visual-studio-code": true, "font-x+y_1.2": true,
		"": false, "-f": false, "--greedy": false, "a b": false, "a;b": false, "Notes": false, "$(x)": false, "a/b": false,
	} {
		if CaskToken.MatchString(token) != want {
			t.Errorf("%q", token)
		}
	}
}
