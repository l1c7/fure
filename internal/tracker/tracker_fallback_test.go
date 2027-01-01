package tracker

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/l1c7/fure/internal/manifest"
	"github.com/l1c7/fure/internal/util"
)

func requireStrace(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("strace"); err != nil {
		t.Skip("strace not installed; skipping fallback integration test")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
}

func runFallbackScript(t *testing.T, root, body string, prescan map[string]*PrescanEntry) *Result {
	t.Helper()
	t.Setenv("FURE_USE_STRACE", "1")
	t.Setenv("FURE_ALLOW_PREFIXES", root)
	t.Setenv("FURE_HOME", filepath.Join(root, "fure"))
	t.Setenv("HOME", filepath.Join(root, "home"))

	script := filepath.Join(root, "install.sh")
	if err := os.WriteFile(script, []byte("#!/bin/bash\nset -e\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	res, err := Run(Options{
		Command: []string{"bash", script},
		WorkDir: root,
		Stdout:  &out,
		Stderr:  &errBuf,
		Prescan: prescan,
	}, filepath.Join(root, "backups"))
	if err != nil {
		t.Fatalf("tracker.Run fallback: %v\nstdout: %s\nstderr: %s", err, out.String(), errBuf.String())
	}
	if res.ExitErr != nil {
		t.Fatalf("script failed: %v\nstderr: %s", res.ExitErr, errBuf.String())
	}
	return res
}

func findFile(files []manifest.File, path string) *manifest.File {
	for i := range files {
		if files[i].Path == path {
			return &files[i]
		}
	}
	return nil
}

// TestFallbackBtimeClassifiesNewAndExistingFiles guards the strace
// fallback regression where post-syscall snapshots made every freshly
// created file look pre-existing, so uninstall left it behind. With btime
// available, new files must be CREATED while pre-existing empty files stay
// MODIFIED (and keep their pre-image backup).
func TestFallbackBtimeClassifiesNewAndExistingFiles(t *testing.T) {
	requireStrace(t)
	root := t.TempDir()
	home := filepath.Join(root, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(home, "existing-empty")
	if err := os.WriteFile(existing, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	body := `
echo data >> "$HOME/newappend"
echo data > "$HOME/newtrunc"
echo x >> "$HOME/existing-empty"
mkdir -p "$HOME/existing-dir"
mkdir -p "$HOME/newdir/sub"
echo payload > "$HOME/newdir/sub/file"
`
	existingDir := filepath.Join(home, "existing-dir")
	if err := os.MkdirAll(existingDir, 0o755); err != nil {
		t.Fatal(err)
	}
	res := runFallbackScript(t, root, body, nil)

	if f := findFile(res.Files, filepath.Join(home, "newappend")); f == nil || f.Op != manifest.Created {
		t.Errorf("newappend = %+v, want CREATED", f)
	}
	if f := findFile(res.Files, filepath.Join(home, "newtrunc")); f == nil || f.Op != manifest.Created {
		t.Errorf("newtrunc = %+v, want CREATED", f)
	}
	f := findFile(res.Files, existing)
	if f == nil || f.Op != manifest.Modified {
		t.Fatalf("existing-empty = %+v, want MODIFIED", f)
	}
	if f.PreMode != "0600" {
		t.Errorf("existing-empty PreMode = %q, want 0600", f.PreMode)
	}
	if f.BackupUnreliable {
		// Under load the documented post-syscall race can let the append
		// land before the snapshot; the tracker must flag that rather
		// than silently hand back a post-write "pre-image".
		if f.Backup != "" {
			t.Errorf("unreliable entry should not keep backup %q", f.Backup)
		}
	} else if f.Backup == "" {
		t.Error("existing-empty should have a pre-image backup")
	} else if b, err := os.ReadFile(filepath.Join(root, "backups", f.Backup)); err != nil || len(b) != 0 {
		t.Errorf("existing-empty backup = %q, err %v; want empty", b, err)
	}
	if f := findFile(res.Files, filepath.Join(home, "newdir", "sub", "file")); f == nil || f.Op != manifest.Created {
		t.Errorf("newdir/sub/file = %+v, want CREATED", f)
	}
	if f := findFile(res.Files, existingDir); f != nil {
		t.Errorf("existing directory touched by mkdir -p should not be tracked: %+v", *f)
	}
}

// TestFallbackPrescanSeedsMetadata guards the prescan metadata gap:
// modifying a prescanned dotfile under the fallback must record
// PreMode/PreUID/PreGID/PreXattrs so uninstall --restore-modified can
// revert metadata, not just bytes.
func TestFallbackPrescanSeedsMetadata(t *testing.T) {
	requireStrace(t)
	root := t.TempDir()
	home := filepath.Join(root, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	rc := filepath.Join(home, ".bashrc")
	if err := os.WriteFile(rc, []byte("# original\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	backupDir := filepath.Join(root, "backups")
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backupDir, "prescanned_bashrc"), []byte("# original\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	prescan := map[string]*PrescanEntry{
		rc: {
			Exists:   true,
			SHA256:   "pre-sha",
			ModeBits: 0o640,
			UID:      1234,
			GID:      5678,
			Xattrs:   map[string]string{"user.test": "00"},
			Backup:   "prescanned_bashrc",
		},
	}
	res := runFallbackScript(t, root, `echo more >> "$HOME/.bashrc"
chmod 755 "$HOME/.bashrc"
`, prescan)
	f := findFile(res.Files, rc)
	if f == nil || f.Op != manifest.Modified {
		t.Fatalf(".bashrc = %+v, want MODIFIED", f)
	}
	if f.PreMode != "0640" {
		t.Errorf("PreMode = %q, want 0640", f.PreMode)
	}
	if f.PreUID != 1234 || f.PreGID != 5678 {
		t.Errorf("PreUID/PreGID = %d/%d, want 1234/5678", f.PreUID, f.PreGID)
	}
	if f.PreXattrs["user.test"] != "00" {
		t.Errorf("PreXattrs = %v, want user.test=00", f.PreXattrs)
	}
	if f.Backup != "prescanned_bashrc" {
		t.Errorf("Backup = %q, want prescanned_bashrc", f.Backup)
	}
}

// TestFallbackPrescanDeletedPropagatesMetadata verifies DELETED entries
// carry mode/owner/xattrs and the backup name through the fallback path
// (using a prescan baseline, since the post-syscall strace snapshot cannot
// stat an already-unlinked file).
func TestFallbackPrescanDeletedPropagatesMetadata(t *testing.T) {
	requireStrace(t)
	root := t.TempDir()
	home := filepath.Join(root, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(home, "goner")
	if err := os.WriteFile(target, []byte("gone\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o640); err != nil {
		t.Fatal(err)
	}
	backupDir := filepath.Join(root, "backups")
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		t.Fatal(err)
	}
	backupName := util.BackupFilename(target)
	if err := os.WriteFile(filepath.Join(backupDir, backupName), []byte("gone\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	sha, _ := util.SHA256File(target)
	prescan := map[string]*PrescanEntry{
		target: {
			Exists: true, SHA256: sha, Mode: "0640", ModeBits: 0o640,
			UID: os.Getuid(), GID: os.Getgid(), Backup: backupName,
		},
	}
	res := runFallbackScript(t, root, `rm "$HOME/goner"
`, prescan)
	f := findFile(res.Files, target)
	if f == nil || f.Op != manifest.Deleted {
		t.Fatalf("goner = %+v, want DELETED", f)
	}
	if f.PreMode != "0640" {
		t.Errorf("PreMode = %q, want 0640", f.PreMode)
	}
	if f.PreUID != os.Getuid() || f.PreGID != os.Getgid() {
		t.Errorf("PreUID/PreGID = %d/%d, want %d/%d", f.PreUID, f.PreGID, os.Getuid(), os.Getgid())
	}
	if f.Backup != backupName {
		t.Errorf("Backup = %q, want %q", f.Backup, backupName)
	}
}

// TestFallbackDirectoryRenameRemapsChildren covers unpack-to-temp + mv on
// the strace fallback path: post-syscall snapshots mark the created dirs
// as existing, but the mkdir event proves the tree is new, so remapping
// must move its children to the final path as CREATED.
func TestFallbackDirectoryRenameRemapsChildren(t *testing.T) {
	requireStrace(t)
	root := t.TempDir()
	prefix := filepath.Join(root, "prefix")
	if err := os.MkdirAll(prefix, 0o755); err != nil {
		t.Fatal(err)
	}
	body := `
mkdir -p "$PREFIX/.tmp-extract/sub"
echo payload > "$PREFIX/.tmp-extract/sub/file"
mv "$PREFIX/.tmp-extract" "$PREFIX/.tool"
`
	t.Setenv("PREFIX", prefix)
	res := runFallbackScript(t, root, strings.ReplaceAll(body, "$PREFIX", prefix), nil)
	want := filepath.Join(prefix, ".tool", "sub", "file")
	if f := findFile(res.Files, want); f == nil || f.Op != manifest.Created {
		t.Errorf("renamed child %s = %+v, want CREATED", want, f)
	}
	old := filepath.Join(prefix, ".tmp-extract", "sub", "file")
	if f := findFile(res.Files, old); f != nil {
		t.Errorf("stale pre-rename path still tracked: %+v", *f)
	}
}
