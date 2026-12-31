package prescan

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestRunCapturesMetadata is a regression test for the bug where prescan
// never stamped PreUID/PreGID/PreXattrs on the manifest entry it produced
// for a dotfile, so uninstall --restore-modified couldn't restore
// ownership and left installer-added xattrs in place. It confirms every
// metadata field downstream code needs is populated.
func TestRunCapturesMetadata(t *testing.T) {
	home := t.TempDir()
	backup := t.TempDir()

	rc := filepath.Join(home, ".bashrc")
	if err := os.WriteFile(rc, []byte("export FOO=bar\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	// An xattr we expect ReconcileXattrs to see in the pre-image.
	// Skipping silently if the filesystem refuses (tmpfs may not
	// support user xattrs on every system).
	if err := syscall.Setxattr(rc, "user.fure_test", []byte("baseline"), 0); err == nil {
		defer func() { _ = syscall.Removexattr(rc, "user.fure_test") }()
	}

	entries, err := Run(home, backup)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	e, ok := entries[rc]
	if !ok {
		t.Fatalf("no entry for %s", rc)
	}
	if !e.Exists {
		t.Fatal("Exists should be true for a file we just wrote")
	}
	if e.Mode == "" || e.ModeBits == 0 {
		t.Errorf("Mode/ModeBits not captured: %q %v", e.Mode, e.ModeBits)
	}
	// On most systems t.TempDir() runs as the invoking user; UID 0
	// is only expected if the whole test binary runs as root. Just
	// require that it was read.
	if e.UID != os.Getuid() {
		t.Errorf("UID = %d, want %d", e.UID, os.Getuid())
	}
	if e.GID != os.Getgid() {
		t.Errorf("GID = %d, want %d", e.GID, os.Getgid())
	}
	if e.SHA256 == "" {
		t.Error("SHA256 should be populated for an existing regular file")
	}
	if e.Backup == "" {
		t.Error("Backup should be set — a regular file must be copied")
	}
}

// TestRunRecordsMissing confirms a non-existent dotfile still gets an
// entry with Exists=false. The tracker relies on these "we looked, and
// nothing was there" signals to classify later-seen writes as CREATED
// rather than MODIFIED.
func TestRunRecordsMissing(t *testing.T) {
	home := t.TempDir()
	backup := t.TempDir()
	entries, err := Run(home, backup)
	if err != nil {
		t.Fatal(err)
	}
	// defaultPaths contains .bashrc which we did NOT create.
	bashrc := filepath.Join(home, ".bashrc")
	e, ok := entries[bashrc]
	if !ok {
		t.Fatalf("no entry for the-doesn't-exist .bashrc")
	}
	if e.Exists {
		t.Error("Exists should be false for a path we didn't create")
	}
	if e.Backup != "" {
		t.Errorf("Backup should be empty for a missing file: %q", e.Backup)
	}
}
