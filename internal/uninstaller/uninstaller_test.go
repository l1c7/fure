package uninstaller

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/l1c7/fure/internal/manifest"
	"github.com/l1c7/fure/internal/paths"
	"github.com/l1c7/fure/internal/util"
)

func setupTempHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("FURE_HOME", home)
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

// TestRestoreMetadataIgnoresZeroMode is the regression test for the
// chmod-to-000 bug. A manifest entry with PreMode="00" (which used to
// show up when the installer's prescan→tracker conversion dropped the
// ModeBits field) must NOT trigger chmod(path, 0000); the file keeps
// its on-disk mode and its xattrs stay intact.
func TestRestoreMetadataIgnoresZeroMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rc")
	if err := os.WriteFile(path, []byte("content\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	// Mimic a manifest that got written with a zero PreMode. The
	// literal shape "00" is what the dropped-ModeBits bug produced;
	// "0" and "000" are included so a future change to the %o
	// formatter can't sneak past the guard.
	cases := []string{"0", "00", "000"}
	for _, bad := range cases {
		var errs []string
		restoreMetadata(manifest.File{Path: path, PreMode: bad}, &errs)
		if len(errs) != 0 {
			t.Errorf("PreMode=%q unexpected errors: %v", bad, errs)
		}
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := st.Mode().Perm(); got != 0o640 {
			t.Errorf("PreMode=%q caused chmod to %o (want 0640)", bad, got)
		}
	}
}

// TestRestoreMetadataAppliesRealMode covers the happy path — a real
// mode string ("0644") does drive chmod, so the zero-guard didn't
// over-fire. Complement to TestRestoreMetadataIgnoresZeroMode.
func TestRestoreMetadataAppliesRealMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rc")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var errs []string
	restoreMetadata(manifest.File{Path: path, PreMode: "0644"}, &errs)
	if len(errs) != 0 {
		t.Errorf("unexpected errors: %v", errs)
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0o644 {
		t.Errorf("mode = %o, want 0644", st.Mode().Perm())
	}
}

// TestUninstallPreservesStateOnError puts the manifest into a state
// where the file delete must fail (parent dir is 0555), then confirms
// (a) rep.Errors is populated, (b) rep.StatePreserved flips on, and
// (c) the package dir on disk is NOT removed — so cmdUninstall's
// `len(rep.Errors) > 0 → return err` branch has a real condition to
// trip, which is what gives scripts a non-zero exit on partial
// failure.
func TestUninstallPreservesStateOnError(t *testing.T) {
	home := setupTempHome(t)
	sb := t.TempDir()

	parent := filepath.Join(sb, "ro")
	if err := os.MkdirAll(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(parent, "f")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Chmod parent to read-only so unlink will fail with EACCES.
	if err := os.Chmod(parent, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0o755) })

	files := []manifest.File{
		{Path: file, Op: manifest.Created, Mode: "0644"},
	}
	newPkg(t, "broken", files)

	var out, errBuf bytes.Buffer
	rep, err := Uninstall(Options{Name: "broken", Stdout: &out, Stderr: &errBuf})
	if err != nil {
		t.Fatalf("Uninstall itself errored: %v", err)
	}
	if len(rep.Errors) == 0 {
		t.Fatal("expected rep.Errors to be populated by the delete failure")
	}
	if !rep.StatePreserved {
		t.Error("StatePreserved should be true when any file op errored")
	}
	// Package dir on disk must still exist for the retry path.
	if _, err := os.Stat(filepath.Join(home, "packages", "broken", "manifest.json")); err != nil {
		t.Errorf("package state was deleted despite errors: %v", err)
	}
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

func TestUninstallResurrectRestoresMetadata(t *testing.T) {
	setupTempHome(t)
	sandbox := t.TempDir()
	target := filepath.Join(sandbox, ".bashrc")
	backupsDir := manifest.BackupDir("res")
	if err := os.MkdirAll(backupsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	backupName := util.BackupFilename(target)
	if err := os.WriteFile(filepath.Join(backupsDir, backupName), []byte("original\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(sandbox, "probe")
	if err := os.WriteFile(probe, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	preXattrs := map[string]string(nil)
	if syscall.Setxattr(probe, "user.fure_test", []byte("base"), 0) == nil {
		preXattrs = map[string]string{"user.fure_test": "62617365"} // hex("base")
		_ = syscall.Removexattr(probe, "user.fure_test")
	}
	m := &manifest.Manifest{Name: "res", InstalledAt: time.Now().UTC(), Files: []manifest.File{{
		Path:      target,
		Op:        manifest.Deleted,
		Backup:    backupName,
		PreMode:   "0640",
		PreUID:    os.Getuid(),
		PreGID:    os.Getgid(),
		PreXattrs: preXattrs,
	}}}
	if err := m.Write(); err != nil {
		t.Fatal(err)
	}
	idx, _ := manifest.LoadIndex()
	idx.Upsert(m)
	_ = idx.Save()

	var out, errBuf bytes.Buffer
	rep, err := Uninstall(Options{Name: "res", RestoreModified: true, Stdout: &out, Stderr: &errBuf})
	if err != nil {
		t.Fatalf("Uninstall: %v\nstderr: %s", err, errBuf.String())
	}
	if len(rep.Errors) != 0 {
		t.Fatalf("unexpected errors: %v", rep.Errors)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("target not resurrected: %v", err)
	}
	if string(got) != "original\n" {
		t.Errorf("content = %q, want original", got)
	}
	st, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o640 {
		t.Errorf("restored mode = %o, want 0640", st.Mode().Perm())
	}
	if preXattrs != nil {
		val := make([]byte, 16)
		n, err := syscall.Getxattr(target, "user.fure_test", val)
		if err != nil || string(val[:n]) != "base" {
			t.Errorf("restored xattr = %q, err %v; want base", val[:n], err)
		}
	}
}

func TestUninstallRejectsBackupSymlink(t *testing.T) {
	setupTempHome(t)
	sandbox := t.TempDir()
	target := filepath.Join(sandbox, ".bashrc")
	if err := os.WriteFile(target, []byte("current"), 0o600); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(sandbox, "victim")
	if err := os.WriteFile(victim, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	backupsDir := manifest.BackupDir("sym")
	if err := os.MkdirAll(backupsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(backupsDir, "bashrc")); err != nil {
		t.Fatal(err)
	}
	m := &manifest.Manifest{Name: "sym", InstalledAt: time.Now().UTC(), Files: []manifest.File{{
		Path: target, Op: manifest.Modified, Backup: "bashrc",
	}}}
	if err := m.Write(); err != nil {
		t.Fatal(err)
	}
	idx, _ := manifest.LoadIndex()
	idx.Upsert(m)
	_ = idx.Save()

	var out, errBuf bytes.Buffer
	rep, err := Uninstall(Options{Name: "sym", RestoreModified: true, Stdout: &out, Stderr: &errBuf})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Errors) == 0 {
		t.Fatal("expected symlink backup to be rejected")
	}
	if b, _ := os.ReadFile(target); string(b) != "current" {
		t.Errorf("target changed via symlink backup: %q", b)
	}
	if b, _ := os.ReadFile(victim); string(b) != "secret" {
		t.Errorf("symlink target modified: %q", b)
	}
}

func TestRestoreMetadataAppliesSpecialBits(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tool")
	if err := os.WriteFile(path, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	var errs []string
	restoreMetadata(manifest.File{Path: path, PreMode: "04755"}, &errs)
	if len(errs) != 0 {
		t.Fatalf("restoreMetadata: %v", errs)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o755 || st.Mode()&os.ModeSetuid == 0 {
		t.Errorf("mode = %v (%o), want setuid + 0755", st.Mode(), st.Mode().Perm())
	}
}

func TestUninstallRejectsForgedManifest(t *testing.T) {
	setupTempHome(t)
	sandbox := t.TempDir()
	victim := filepath.Join(sandbox, "victim")
	if err := os.WriteFile(victim, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	forged := &manifest.Manifest{Name: "forged", InstalledAt: time.Now().UTC(), Files: []manifest.File{
		{Path: victim, Op: manifest.Created},
		{Path: filepath.Join(sandbox, "other"), Op: manifest.Modified, Backup: "../../../../etc/passwd"},
	}}
	if err := forged.Write(); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if _, err := Uninstall(Options{Name: "forged", RestoreModified: true, Force: true, Stdout: &out, Stderr: &errBuf}); err == nil {
		t.Fatal("Uninstall accepted a forged manifest; expected validation error")
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != "secret" {
		t.Fatalf("forged manifest deleted/altered victim: content=%q err=%v", b, err)
	}
}

func TestUninstallAddedLinesRefusesSymlinkTarget(t *testing.T) {
	setupTempHome(t)
	sandbox := t.TempDir()
	victim := filepath.Join(sandbox, "victim")
	block := "export PATH=\"$HOME/.bun/bin:$PATH\""
	if err := os.WriteFile(victim, []byte("# root file\n"+block+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(sandbox, ".bashrc")
	if err := os.Symlink(victim, target); err != nil {
		t.Fatal(err)
	}
	m := &manifest.Manifest{Name: "sym", InstalledAt: time.Now().UTC(), Files: []manifest.File{{
		Path:       target,
		Op:         manifest.Modified,
		AddedLines: []string{block},
	}}}
	if err := m.Write(); err != nil {
		t.Fatal(err)
	}
	idx, _ := manifest.LoadIndex()
	idx.Upsert(m)
	_ = idx.Save()

	var out, errBuf bytes.Buffer
	rep, err := Uninstall(Options{Name: "sym", RestoreModified: true, Stdout: &out, Stderr: &errBuf})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Restored) != 0 {
		t.Fatalf("symlink target reported restored: %v", rep.Restored)
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != "# root file\n"+block+"\n" {
		t.Fatalf("victim altered through symlink: content=%q err=%v", b, err)
	}
}

func TestPlanServiceCleanup(t *testing.T) {
	m := &manifest.Manifest{
		Files: []manifest.File{
			{Path: "/etc/systemd/system/foo.service", Op: manifest.Created},
			{Path: "/etc/systemd/system/foo.timer", Op: manifest.Created},
			{Path: "/etc/systemd/system/multi-user.target.wants/foo.service", Op: manifest.Created}, // symlink, ignored
			{Path: "/lib/systemd/system/bar.service", Op: manifest.Created},
			{Path: "/etc/udev/rules.d/99-foo.rules", Op: manifest.Created},
			{Path: "/etc/cron.d/foo", Op: manifest.Created},
			{Path: "/usr/local/bin/foo", Op: manifest.Created},               // not a service
			{Path: "/etc/systemd/system/foo.service", Op: manifest.Modified}, // modified != removed
		},
	}
	// Add one dup to ensure dedupe.
	m.Files = append(m.Files, manifest.File{Path: "/etc/systemd/system/foo.service", Op: manifest.Created})

	p := planServiceCleanup(m)
	want := map[string]bool{"foo.service": true, "foo.timer": true, "bar.service": true}
	got := map[string]bool{}
	for _, u := range p.units {
		got[u] = true
	}
	for k := range want {
		if !got[k] {
			t.Errorf("missing unit %q in plan", k)
		}
	}
	// The wants/ symlink should NOT show up as its own unit — the
	// systemd dir filter excludes subdirectories.
	if got["foo.service"] && len(p.units) > 3 {
		t.Errorf("unexpected extras: %v", p.units)
	}
	if !p.systemdReload {
		t.Error("systemdReload should be true")
	}
	if !p.udevReload {
		t.Error("udevReload should be true")
	}
	if !p.cronReload {
		t.Error("cronReload should be true")
	}
}

func TestPlanServiceCleanup_empty(t *testing.T) {
	m := &manifest.Manifest{Files: []manifest.File{
		{Path: "/usr/local/bin/foo", Op: manifest.Created},
	}}
	p := planServiceCleanup(m)
	if len(p.units) != 0 || p.systemdReload || p.udevReload || p.cronReload {
		t.Errorf("expected empty plan, got %+v", p)
	}
}

func TestRemoveAppendedLines_matches(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "bashrc")
	initial := "# user content\nexport EDITOR=nvim\n"
	added := []string{`export PATH="$HOME/.myapp/bin:$PATH"`, `source ~/.myapp/completions`}
	content := initial + strings.Join(added, "\n") + "\n"
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	ok, err := removeAppendedLines(p, added)
	if err != nil || !ok {
		t.Fatalf("expected success, got ok=%v err=%v", ok, err)
	}
	got, _ := os.ReadFile(p)
	if string(got) != initial {
		t.Errorf("after revert:\n%q\nwant:\n%q", string(got), initial)
	}
}

func TestRemoveAppendedLines_userTouchedIt(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "bashrc")
	// User modified the appended lines — our clean removal must refuse.
	got := "# user content\nexport PATH=\"$HOME/.myapp/bin:custom:$PATH\"\n"
	if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
		t.Fatal(err)
	}
	ok, err := removeAppendedLines(p, []string{`export PATH="$HOME/.myapp/bin:$PATH"`})
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	if ok {
		t.Error("expected ok=false when user modified the appended line")
	}
	after, _ := os.ReadFile(p)
	if string(after) != got {
		t.Errorf("file was modified despite ok=false")
	}
}

func TestRemoveAppendedLines_noTrailingNewline(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "profile")
	initial := "hi\n"
	added := []string{"line1", "line2"}
	content := initial + strings.Join(added, "\n") // no trailing newline
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	ok, err := removeAppendedLines(p, added)
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	got, _ := os.ReadFile(p)
	if string(got) != initial {
		t.Errorf("after revert: %q, want %q", got, initial)
	}
}

// TestUninstallIncompleteManifestWarnsAndChecksLiveness ensures a
// tracking_incomplete manifest is surfaced at uninstall time and that
// recorded daemons are labelled by actual liveness (start-time aware),
// not by the mere presence of a PID. The alive entry points at this test
// process; the dead entry uses an unallocated PID with a made-up start.
func TestUninstallIncompleteManifestWarnsAndChecksLiveness(t *testing.T) {
	setupTempHome(t)
	sb := t.TempDir()
	file := filepath.Join(sb, "created")
	newPkg(t, "inc", []manifest.File{{Path: file, Op: manifest.Created, Mode: "0644"}})

	m, err := manifest.Load("inc")
	if err != nil {
		t.Fatal(err)
	}
	self := os.Getpid()
	m.TrackingIncomplete = true
	m.SpawnedDaemons = []manifest.Daemon{
		{PID: self, StartTime: util.ProcStartTime(self), Cmdline: "test-alive"},
		{PID: 99999999, StartTime: 1, Cmdline: "test-dead"},
	}
	if err := m.Write(); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if _, err := Uninstall(Options{Name: "inc", Stdout: &out, Stderr: &errBuf}); err != nil {
		t.Fatalf("Uninstall: %v\nstderr: %s", err, errBuf.String())
	}
	got := out.String()
	if !strings.Contains(got, "tracking was incomplete") {
		t.Errorf("uninstall output missing incomplete-tracking warning:\n%s", got)
	}
	if !strings.Contains(got, "test-alive") || !strings.Contains(got, "[still running]") {
		t.Errorf("alive daemon not labelled still running:\n%s", got)
	}
	// The dead entry must be labelled exited, not still running.
	for _, line := range strings.Split(got, "\n") {
		if strings.Contains(line, "test-dead") && (strings.Contains(line, "[still running]") || !strings.Contains(line, "[exited]")) {
			t.Errorf("dead daemon mislabelled: %q", line)
		}
	}
}

func TestUninstallJSONReportsTrackingIncomplete(t *testing.T) {
	setupTempHome(t)
	sb := t.TempDir()
	file := filepath.Join(sb, "created")
	newPkg(t, "incjson", []manifest.File{{Path: file, Op: manifest.Created, Mode: "0644"}})
	m, err := manifest.Load("incjson")
	if err != nil {
		t.Fatal(err)
	}
	m.TrackingIncomplete = true
	if err := m.Write(); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if _, err := Uninstall(Options{Name: "incjson", JSON: true, Stdout: &out, Stderr: &errBuf}); err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if !strings.Contains(out.String(), `"tracking_incomplete":true`) {
		t.Errorf("JSON output missing tracking_incomplete=true: %s", out.String())
	}
}

func TestRestoreMetadataRefusesFinalSymlink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	var errs []string
	if restoreMetadata(manifest.File{Path: link, PreMode: "0777"}, &errs); len(errs) == 0 {
		t.Fatal("restoreMetadata followed a symlink; expected refusal")
	}
	st, err := os.Stat(victim)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("victim mode changed through symlink: %o", st.Mode().Perm())
	}
}

func TestUninstallRejectsSymlinkedAncestorOnDelete(t *testing.T) {
	setupTempHome(t)
	sandbox := t.TempDir()
	victimDir := filepath.Join(t.TempDir(), "victim")
	if err := os.MkdirAll(victimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(victimDir, "secret")
	linkDir := filepath.Join(sandbox, "linkdir")
	if err := os.Symlink(victimDir, linkDir); err != nil {
		t.Fatal(err)
	}
	newPkg(t, "symparent", []manifest.File{{
		Path: filepath.Join(linkDir, "secret"), Op: manifest.Created,
	}})
	// newPkg writes Created fixtures through the path; establish the
	// victim content after fixture setup so we test Uninstall itself.
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	rep, err := Uninstall(Options{Name: "symparent", Stdout: &out, Stderr: &errBuf})
	if err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if len(rep.Errors) == 0 {
		t.Fatal("uninstall traversed a symlinked ancestor; expected error")
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != "keep" {
		t.Fatalf("victim deleted through symlinked parent: content=%q err=%v", b, err)
	}
}

func TestUninstallRejectsSymlinkedAncestorOnResurrect(t *testing.T) {
	setupTempHome(t)
	sandbox := t.TempDir()
	victimDir := filepath.Join(t.TempDir(), "victim")
	if err := os.MkdirAll(victimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(sandbox, "linkdir")
	if err := os.Symlink(victimDir, linkDir); err != nil {
		t.Fatal(err)
	}
	backupsDir := manifest.BackupDir("symres")
	if err := os.MkdirAll(backupsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backupsDir, "b"), []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &manifest.Manifest{Name: "symres", InstalledAt: time.Now().UTC(), Files: []manifest.File{{
		Path: filepath.Join(linkDir, "planted"), Op: manifest.Deleted, Backup: "b",
	}}}
	if err := m.Write(); err != nil {
		t.Fatal(err)
	}
	idx, _ := manifest.LoadIndex()
	idx.Upsert(m)
	_ = idx.Save()

	var out, errBuf bytes.Buffer
	rep, err := Uninstall(Options{Name: "symres", RestoreModified: true, Stdout: &out, Stderr: &errBuf})
	if err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if len(rep.Errors) == 0 {
		t.Fatal("resurrect traversed a symlinked ancestor; expected error")
	}
	if _, err := os.Stat(filepath.Join(victimDir, "planted")); !os.IsNotExist(err) {
		t.Fatalf("file planted through symlinked parent: err=%v", err)
	}
}

func TestUninstallRefusesMetadataOnlySymlinkTarget(t *testing.T) {
	setupTempHome(t)
	sandbox := t.TempDir()
	victim := filepath.Join(sandbox, "victim")
	if err := os.WriteFile(victim, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(sandbox, "rc")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	newPkg(t, "symmeta", []manifest.File{{
		Path: link, Op: manifest.Modified, PreMode: "0777",
	}})
	var out, errBuf bytes.Buffer
	rep, err := Uninstall(Options{Name: "symmeta", RestoreModified: true, Force: true, Stdout: &out, Stderr: &errBuf})
	if err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if len(rep.Errors) == 0 {
		t.Fatal("expected error refusing metadata restore through symlink")
	}
	if len(rep.Restored) != 0 {
		t.Fatalf("symlink target reported restored: %v", rep.Restored)
	}
	st, err := os.Stat(victim)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("victim mode changed through symlink: %o", st.Mode().Perm())
	}
}

func TestUninstallAddedLinesWorksWhenBackupPruned(t *testing.T) {
	setupTempHome(t)
	sandbox := t.TempDir()
	rc := filepath.Join(sandbox, ".bashrc")
	base := "# user\n"
	block := "export PATH=\"$HOME/.demo/bin:$PATH\""
	if err := os.WriteFile(rc, []byte(base+block+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	newPkg(t, "pruned", []manifest.File{{
		Path: rc, Op: manifest.Modified,
		AddedLines:       []string{block},
		BackupUnreliable: true, // what cmdClean now sets after removing the backup
	}})
	var out, errBuf bytes.Buffer
	rep, err := Uninstall(Options{Name: "pruned", RestoreModified: true, Stdout: &out, Stderr: &errBuf})
	if err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if len(rep.Errors) != 0 || len(rep.Restored) != 1 {
		t.Fatalf("line-level revert should still work after backup prune: restored=%v errors=%v", rep.Restored, rep.Errors)
	}
	if b, _ := os.ReadFile(rc); string(b) != base {
		t.Fatalf("appended lines not removed: %q", b)
	}
}

func TestUninstallRefusesMetadataFallbackWhenBackupPruned(t *testing.T) {
	setupTempHome(t)
	sandbox := t.TempDir()
	rc := filepath.Join(sandbox, ".bashrc")
	if err := os.WriteFile(rc, []byte("current"), 0o600); err != nil {
		t.Fatal(err)
	}
	newPkg(t, "prunedmeta", []manifest.File{{
		Path: rc, Op: manifest.Modified, PreMode: "0644",
		BackupUnreliable: true,
	}})
	var out, errBuf bytes.Buffer
	rep, err := Uninstall(Options{Name: "prunedmeta", RestoreModified: true, Force: true, Stdout: &out, Stderr: &errBuf})
	if err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if len(rep.Errors) == 0 || len(rep.Restored) != 0 {
		t.Fatalf("expected refusal, got restored=%v errors=%v", rep.Restored, rep.Errors)
	}
	st, _ := os.Stat(rc)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode changed via metadata fallback: %o", st.Mode().Perm())
	}
}

func TestDriftFailsClosedOnNonRegularOrUnreadable(t *testing.T) {
	setupTempHome(t)
	sandbox := t.TempDir()
	sha, err := func() (string, error) {
		p := filepath.Join(sandbox, "orig")
		if err := os.WriteFile(p, []byte("expected"), 0o600); err != nil {
			return "", err
		}
		return util.SHA256File(p)
	}()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		build func(path string) error
	}{
		{"fifo", func(path string) error {
			return syscall.Mkfifo(path, 0o600)
		}},
		{"directory", func(path string) error {
			return os.Mkdir(path, 0o700)
		}},
		{"unreadable", func(path string) error {
			if err := os.WriteFile(path, []byte("expected"), 0o000); err != nil {
				return err
			}
			if os.Geteuid() == 0 {
				t.Skip("root can read mode 000 files")
			}
			return nil
		}},
	}
	for i, tc := range cases {
		path := filepath.Join(sandbox, tc.name)
		if err := tc.build(path); err != nil {
			t.Fatal(err)
		}
		name := "drift" + string(rune('a'+i))
		m := &manifest.Manifest{Name: name, InstalledAt: time.Now().UTC(), Files: []manifest.File{{Path: path, Op: manifest.Created, SHA256: sha}}}
		if err := m.Write(); err != nil {
			t.Fatal(err)
		}
		idx, _ := manifest.LoadIndex()
		idx.Upsert(m)
		if err := idx.Save(); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		_, err := Uninstall(Options{Name: name, Stdout: &out, Stderr: &errBuf})
		if err == nil {
			t.Errorf("%s: Uninstall accepted unverifiable file without drift", tc.name)
		}
		if !strings.Contains(errBuf.String(), path) {
			t.Errorf("%s: drift output did not mention %s: %s", tc.name, path, errBuf.String())
		}
	}
}

func TestSharedOwnershipFailsClosedOnBrokenManifest(t *testing.T) {
	setupTempHome(t)
	sandbox := t.TempDir()
	selfFile := filepath.Join(sandbox, "self")
	if err := os.WriteFile(selfFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	newPkg(t, "selfpkg", []manifest.File{{Path: selfFile, Op: manifest.Created}})
	badDir := filepath.Join(paths.PackagesDir(), "broken")
	if err := os.MkdirAll(badDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badDir, "manifest.json"), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	_, err := Uninstall(Options{Name: "selfpkg", Stdout: &out, Stderr: &errBuf})
	if err == nil || !strings.Contains(err.Error(), "shared-file ownership check") {
		t.Fatalf("Uninstall with corrupt peer manifest = %v, want ownership check error", err)
	}
	if _, err := os.Stat(selfFile); err != nil {
		t.Fatalf("file was deleted despite failed ownership check: %v", err)
	}
}

func TestSharedOwnershipScansPackagesWhenIndexMissing(t *testing.T) {
	setupTempHome(t)
	sandbox := t.TempDir()
	shared := filepath.Join(sandbox, "shared")
	if err := os.WriteFile(shared, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	newPkg(t, "a", []manifest.File{{Path: shared, Op: manifest.Created}})
	b := &manifest.Manifest{Name: "b", InstalledAt: time.Now().UTC(), Files: []manifest.File{{Path: shared, Op: manifest.Created}}}
	if err := b.Write(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(paths.IndexFile()); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	rep, err := Uninstall(Options{Name: "a", Stdout: &out, Stderr: &errBuf})
	if err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if _, err := os.Stat(shared); err != nil {
		t.Fatalf("shared file deleted because missing index hid peer manifest: %v", err)
	}
	if len(rep.SkippedShared) != 1 || !strings.Contains(rep.SkippedShared[0], "b") {
		t.Fatalf("SkippedShared = %v, want owner b", rep.SkippedShared)
	}
}
