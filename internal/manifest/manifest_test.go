package manifest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func withTempHome(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("FURE_HOME", dir)
	t.Setenv("XDG_DATA_HOME", filepath.Join(dir, "xdg"))
}

func TestWriteLoadRoundTrip(t *testing.T) {
	withTempHome(t)
	m := &Manifest{
		Name:        "demo",
		Source:      "https://example.com/i.sh",
		InstalledAt: time.Now().UTC().Truncate(time.Second),
		Files: []File{
			{Path: "/opt/demo/bin/demo", Op: Created, SHA256: "abc", Mode: "0755"},
			{Path: "/home/x/.bashrc", Op: Modified, PreSHA256: "pre", PostSHA256: "post", Backup: "x_.bashrc"},
		},
	}
	if err := m.Write(); err != nil {
		t.Fatal(err)
	}
	if !Exists("demo") {
		t.Fatal("Exists should be true")
	}
	got, err := Load("demo")
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != m.Name || got.Source != m.Source {
		t.Fatalf("roundtrip mismatch: %+v", got)
	}
	if len(got.Files) != 2 {
		t.Fatalf("wanted 2 files, got %d", len(got.Files))
	}
	// sorted by path
	if got.Files[0].Path > got.Files[1].Path {
		t.Fatal("files not sorted by path")
	}
}

func TestIndexUpsertAndRemove(t *testing.T) {
	withTempHome(t)
	idx, err := LoadIndex()
	if err != nil {
		t.Fatal(err)
	}
	m := &Manifest{Name: "a", InstalledAt: time.Now().UTC(), Files: []File{{Path: "/x"}}, InstallFailed: true}
	idx.Upsert(m)
	if err := idx.Save(); err != nil {
		t.Fatal(err)
	}
	// Re-read fresh.
	idx2, err := LoadIndex()
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := idx2.Packages["a"]
	if !ok {
		t.Fatal("entry missing after save")
	}
	if !entry.InstallFailed {
		t.Fatal("install_failed not persisted")
	}
	idx2.Remove("a")
	_ = idx2.Save()
	idx3, _ := LoadIndex()
	if _, ok := idx3.Packages["a"]; ok {
		t.Fatal("entry still present after Remove")
	}
}

func TestLoadMissing(t *testing.T) {
	withTempHome(t)
	if _, err := Load("nope"); err == nil {
		t.Fatal("want error for missing manifest")
	}
}

func TestValidateRejectsUnsafeEntries(t *testing.T) {
	withTempHome(t)
	store := os.Getenv("FURE_HOME")
	cases := []struct {
		name string
		f    File
	}{
		{"relative path", File{Path: "etc/passwd", Op: Created}},
		{"unclean path", File{Path: "/etc/../etc/passwd", Op: Created}},
		{"root path", File{Path: "/", Op: Created}},
		{"empty path", File{Path: "", Op: Created}},
		{"NUL path", File{Path: "/etc/pass\x00wd", Op: Created}},
		{"store path", File{Path: filepath.Join(store, "packages", "x"), Op: Created}},
		{"store ancestor", File{Path: filepath.Dir(store), Op: Created}},
		{"bad op", File{Path: "/opt/x", Op: "BOGUS"}},
		{"backup traversal", File{Path: "/opt/x", Op: Modified, Backup: "../victim"}},
		{"backup subdir", File{Path: "/opt/x", Op: Modified, Backup: "sub/victim"}},
		{"backup dot", File{Path: "/opt/x", Op: Modified, Backup: ".."}},
	}
	for _, tc := range cases {
		m := &Manifest{Name: "demo", Files: []File{tc.f}}
		if err := m.Validate(); err == nil {
			t.Errorf("%s: Validate accepted unsafe entry %+v", tc.name, tc.f)
		}
	}
	badName := &Manifest{Name: "../escape", Files: []File{{Path: "/opt/demo/bin/demo", Op: Created}}}
	if err := badName.Validate(); err == nil {
		t.Error("Validate accepted invalid manifest name")
	}
	good := &Manifest{Name: "demo", Files: []File{
		{Path: "/opt/demo/bin/demo", Op: Created},
		{Path: "/home/x/.bashrc", Op: Modified, Backup: "home_x_.bashrc-abc"},
	}}
	if err := good.Validate(); err != nil {
		t.Errorf("Validate rejected safe manifest: %v", err)
	}
}

func TestLoadRejectsForgedManifest(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("FURE_HOME", dir)
	pkgDir := filepath.Join(dir, "packages", "forged")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	forged := &Manifest{Name: "forged", Files: []File{
		{Path: "/etc/passwd", Op: Modified, Backup: "../../../../etc/shadow"},
	}}
	b, _ := json.Marshal(forged)
	if err := os.WriteFile(filepath.Join(pkgDir, "manifest.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load("forged"); err == nil {
		t.Fatal("Load accepted forged manifest with traversal backup")
	}
}

func TestLoadRejectsEmbeddedNameMismatch(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("FURE_HOME", dir)
	pkgDir := filepath.Join(dir, "packages", "alias")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	other := &Manifest{Name: "other", Files: []File{{Path: "/opt/x", Op: Created}}}
	b, _ := json.Marshal(other)
	if err := os.WriteFile(filepath.Join(pkgDir, "manifest.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load("alias"); err == nil {
		t.Fatal("Load accepted a manifest whose embedded name differs from its directory")
	}
}

func TestBackupDir(t *testing.T) {
	withTempHome(t)
	d := BackupDir("foo")
	if !filepath.IsAbs(d) {
		t.Fatalf("BackupDir not absolute: %s", d)
	}
	// Creating it should work.
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
}
