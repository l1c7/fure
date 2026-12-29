package manifest

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func withTempHome(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("FERRET_HOME", dir)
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
