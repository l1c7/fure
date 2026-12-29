package uninstaller

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ferret/ferret/internal/manifest"
)

func setupTempHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("FERRET_HOME", home)
	return home
}

// newPkg writes a manifest + the physical files it describes into a sandbox.
func newPkg(t *testing.T, name string, files []manifest.File) {
	t.Helper()
	m := &manifest.Manifest{Name: name, InstalledAt: time.Now().UTC(), Files: files}
	for _, f := range files {
		if f.Op != manifest.Created {
			continue
		}
		if f.IsDir {
			os.MkdirAll(f.Path, 0o755)
			continue
		}
		os.MkdirAll(filepath.Dir(f.Path), 0o755)
		os.WriteFile(f.Path, []byte("x"), 0o644)
	}
	if err := m.Write(); err != nil {
		t.Fatal(err)
	}
	idx, _ := manifest.LoadIndex()
	idx.Upsert(m)
	_ = idx.Save()
}

func TestUninstallDeletesCreatedAndPrunesDirs(t *testing.T) {
	setupTempHome(t)
	sandbox := t.TempDir()
	files := []manifest.File{
		{Path: filepath.Join(sandbox, "pkg"), Op: manifest.Created, IsDir: true, Mode: "0755"},
		{Path: filepath.Join(sandbox, "pkg", "bin"), Op: manifest.Created, IsDir: true, Mode: "0755"},
		{Path: filepath.Join(sandbox, "pkg", "bin", "tool"), Op: manifest.Created, Mode: "0755"},
	}
	newPkg(t, "demo", files)

	var out, errBuf bytes.Buffer
	rep, err := Uninstall(Options{Name: "demo", Stdout: &out, Stderr: &errBuf})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.DeletedFiles) != 1 {
		t.Fatalf("want 1 file deleted, got %v", rep.DeletedFiles)
	}
	if len(rep.PrunedDirs) != 2 {
		t.Fatalf("want 2 dirs pruned, got %v", rep.PrunedDirs)
	}
	if _, err := os.Stat(filepath.Join(sandbox, "pkg")); !os.IsNotExist(err) {
		t.Fatal("pkg dir should be gone")
	}
}

func TestUninstallKeepsNonEmptyDirs(t *testing.T) {
	setupTempHome(t)
	sandbox := t.TempDir()
	files := []manifest.File{
		{Path: filepath.Join(sandbox, "pkg"), Op: manifest.Created, IsDir: true},
	}
	newPkg(t, "demo", files)
	// Put an untracked file inside pkg/ — uninstall should refuse to rmdir.
	os.WriteFile(filepath.Join(sandbox, "pkg", "stray"), []byte("x"), 0o644)

	var out bytes.Buffer
	rep, err := Uninstall(Options{Name: "demo", Stdout: &out, Stderr: &out})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.DirsKept) != 1 {
		t.Fatalf("want 1 dir kept, got %v", rep.DirsKept)
	}
	if !strings.Contains(out.String(), "dirs kept (non-empty)") {
		t.Fatalf("summary should mention kept dirs, got %q", out.String())
	}
}

func TestUninstallSkipsModifiedByDefault(t *testing.T) {
	setupTempHome(t)
	sandbox := t.TempDir()
	rc := filepath.Join(sandbox, ".bashrc")
	os.WriteFile(rc, []byte("hello"), 0o644)

	backupsDir := manifest.BackupDir("demo")
	os.MkdirAll(backupsDir, 0o755)
	os.WriteFile(filepath.Join(backupsDir, "bashrc"), []byte("original"), 0o644)

	// No SHA on the entry so the drift check skips it. Covers the "we knew
	// the file got modified but didn't record a hash" case.
	files := []manifest.File{{Path: rc, Op: manifest.Modified, Backup: "bashrc"}}
	newPkg(t, "demo", files)

	var out bytes.Buffer
	rep, _ := Uninstall(Options{Name: "demo", Stdout: &out, Stderr: &out})
	if len(rep.SkippedModified) != 1 {
		t.Fatalf("want skipped, got %v", rep.SkippedModified)
	}
	if b, _ := os.ReadFile(rc); string(b) != "hello" {
		t.Fatalf("rc should be unchanged, got %q", b)
	}
}

func TestUninstallRestoreModified(t *testing.T) {
	setupTempHome(t)
	sandbox := t.TempDir()
	rc := filepath.Join(sandbox, ".bashrc")
	os.WriteFile(rc, []byte("hello"), 0o644)

	backupsDir := manifest.BackupDir("demo")
	os.MkdirAll(backupsDir, 0o755)
	os.WriteFile(filepath.Join(backupsDir, "bashrc"), []byte("original"), 0o644)

	files := []manifest.File{{Path: rc, Op: manifest.Modified, Backup: "bashrc"}}
	newPkg(t, "demo", files)

	var out bytes.Buffer
	_, err := Uninstall(Options{Name: "demo", RestoreModified: true, Stdout: &out, Stderr: &out})
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(rc); string(b) != "original" {
		t.Fatalf("rc should be restored, got %q", b)
	}
}

func TestUninstallRefusesUnreliableBackup(t *testing.T) {
	setupTempHome(t)
	sandbox := t.TempDir()
	rc := filepath.Join(sandbox, ".bashrc")
	os.WriteFile(rc, []byte("current"), 0o644)
	files := []manifest.File{{
		Path: rc, Op: manifest.Modified, BackupUnreliable: true,
	}}
	newPkg(t, "demo", files)

	var out bytes.Buffer
	rep, _ := Uninstall(Options{Name: "demo", RestoreModified: true, Stdout: &out, Stderr: &out})
	if len(rep.Errors) == 0 {
		t.Fatal("expected error about unreliable backup")
	}
	if b, _ := os.ReadFile(rc); string(b) != "current" {
		t.Fatalf("file should not be touched, got %q", b)
	}
}

func TestUninstallDryRun(t *testing.T) {
	setupTempHome(t)
	sandbox := t.TempDir()
	f := filepath.Join(sandbox, "tool")
	os.WriteFile(f, []byte("bin"), 0o755)
	// No SHA so drift check skips.
	newPkg(t, "demo", []manifest.File{{Path: f, Op: manifest.Created}})

	var out bytes.Buffer
	rep, _ := Uninstall(Options{Name: "demo", DryRun: true, Stdout: &out, Stderr: &out})
	if len(rep.DeletedFiles) != 1 {
		t.Fatalf("dry-run should count: %v", rep.DeletedFiles)
	}
	if _, err := os.Stat(f); err != nil {
		t.Fatal("dry run should not touch files")
	}
	if !manifest.Exists("demo") {
		t.Fatal("dry run should not remove the package record")
	}
}

func TestSharedFileNotDeleted(t *testing.T) {
	setupTempHome(t)
	sandbox := t.TempDir()
	shared := filepath.Join(sandbox, "shared.sh")
	os.WriteFile(shared, []byte("x"), 0o644)

	// Two packages claim the same path.
	newPkg(t, "a", []manifest.File{{Path: shared, Op: manifest.Created}})
	newPkg(t, "b", []manifest.File{{Path: shared, Op: manifest.Created}})

	var out bytes.Buffer
	rep, err := Uninstall(Options{Name: "a", Stdout: &out, Stderr: &out})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.SkippedShared) != 1 {
		t.Fatalf("want 1 skipped-shared, got %+v", rep.SkippedShared)
	}
	if _, err := os.Stat(shared); err != nil {
		t.Fatal("shared file should still exist")
	}
	if !strings.Contains(rep.SkippedShared[0], "b") {
		t.Fatalf("skipped-shared should mention owner b: %q", rep.SkippedShared[0])
	}
	// Now uninstall b — no one else owns shared, so it should be removed.
	rep2, err := Uninstall(Options{Name: "b", Stdout: &out, Stderr: &out})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep2.DeletedFiles) != 1 {
		t.Fatalf("want 1 deleted after sole owner uninstalls, got %+v", rep2.DeletedFiles)
	}
	if _, err := os.Stat(shared); !os.IsNotExist(err) {
		t.Fatal("shared should be gone after last owner removed")
	}
}

func TestUninstallDrift(t *testing.T) {
	setupTempHome(t)
	sandbox := t.TempDir()
	f := filepath.Join(sandbox, "tool")
	os.WriteFile(f, []byte("new content"), 0o755)
	// Manifest records a different sha256 — drift.
	newPkg(t, "demo", []manifest.File{{Path: f, Op: manifest.Created, SHA256: "deadbeef"}})

	var out, errBuf bytes.Buffer
	_, err := Uninstall(Options{Name: "demo", Stdout: &out, Stderr: &errBuf})
	if err == nil {
		t.Fatal("expected drift error")
	}
	// --force should override.
	_, err = Uninstall(Options{Name: "demo", Force: true, Stdout: &out, Stderr: &errBuf})
	if err != nil {
		t.Fatalf("force should succeed: %v", err)
	}
}
