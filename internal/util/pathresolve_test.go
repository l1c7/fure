package util

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveSymlinksFinalFile(t *testing.T) {
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(realDir, "target")
	if err := os.WriteFile(target, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	if got := ResolveSymlinks(link, true); got != target {
		t.Errorf("ResolveSymlinks(link, true) = %q, want %q", got, target)
	}
	if got := ResolveSymlinks(link, false); got != link {
		t.Errorf("ResolveSymlinks(link, false) = %q, want %q (unlink semantics)", got, link)
	}
}

func TestResolveSymlinksDanglingAndParents(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	parentLink := filepath.Join(dir, "parent")
	if err := os.Symlink(real, parentLink); err != nil {
		t.Fatal(err)
	}
	// Dangling final symlink: open(O_CREAT) creates the target, so we
	// must resolve to the target even though it does not exist yet.
	dangling := filepath.Join(parentLink, "dangling")
	want := filepath.Join(real, "target")
	if err := os.Symlink("target", dangling); err != nil {
		t.Fatal(err)
	}
	if got := ResolveSymlinks(dangling, true); got != want {
		t.Errorf("ResolveSymlinks(dangling, true) = %q, want %q", got, want)
	}
	// Without following the final component, the parent symlink still
	// resolves; the final link name is preserved.
	linkInReal := filepath.Join(parentLink, "sym")
	if err := os.Symlink("target", linkInReal); err != nil {
		t.Fatal(err)
	}
	wantLink := filepath.Join(real, "sym")
	if got := ResolveSymlinks(linkInReal, false); got != wantLink {
		t.Errorf("ResolveSymlinks(linkInReal, false) = %q, want %q", got, wantLink)
	}
}

func TestResolveSymlinksLoopTerminates(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	b := filepath.Join(dir, "b")
	if err := os.Symlink(b, a); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(a, b); err != nil {
		t.Fatal(err)
	}
	got := ResolveSymlinks(a, true)
	if got == "" {
		t.Fatal("ResolveSymlinks returned empty path for symlink loop")
	}
}
