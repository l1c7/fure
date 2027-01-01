package util

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupFilenameCollisionFree(t *testing.T) {
	pairs := [][2]string{
		{"/home/users/alice/.bashrc", "/home/users/alice_.bashrc"},
		{"/a/b_c", "/a_b/c"},
		{"/x/y", "/x_y"},
		{"/", "/root"},
	}
	for _, p := range pairs {
		a, b := BackupFilename(p[0]), BackupFilename(p[1])
		if a == b {
			t.Errorf("BackupFilename(%q) == BackupFilename(%q) == %q; paths collided", p[0], p[1], a)
		}
	}
	for _, p := range []string{"/home/users/alice/.bashrc", "/", "/a/b c/d"} {
		name := BackupFilename(p)
		if strings.ContainsAny(name, "/\\") || name == "" || name == "." || name == ".." {
			t.Errorf("BackupFilename(%q) = %q is not a safe basename", p, name)
		}
		if len(name) > 255 {
			t.Errorf("BackupFilename(%q) length %d exceeds NAME_MAX", p, len(name))
		}
		if got := BackupFilename(p); got != name {
			t.Errorf("BackupFilename(%q) is not deterministic: %q vs %q", p, got, name)
		}
	}
}

func TestUnixModeRoundTrip(t *testing.T) {
	m := os.ModeSetuid | os.ModeSetgid | os.ModeSticky | 0o755
	if got := UnixMode(m); got != 0o7755 {
		t.Errorf("UnixMode(%v) = %#o, want 07755", m, uint32(got))
	}
	if got := FileModeFromUnix(0o7755); got != m {
		t.Errorf("FileModeFromUnix(07755) = %v, want %v", got, m)
	}
	if got := FileModeFromUnix(0o4755); got != os.ModeSetuid|0o755 {
		t.Errorf("FileModeFromUnix(04755) = %v, want setuid+0755", got)
	}
}

func TestWriteFileAtomicDoesNotFollowPredictableTmp(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "target")
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Old code wrote through dst+".tmp" / dst+".partial"; plant a symlink
	// there before calling the atomic writer.
	if err := os.Symlink(victim, dst+".tmp"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, dst+".partial"); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(dst, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "new" {
		t.Errorf("dst = %q, want new", b)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Errorf("victim was overwritten through predictable tmp path: %q", b)
	}
}
