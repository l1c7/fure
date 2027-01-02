package lockfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSaveLoadRoundtrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fure.lock")

	l := New()
	l.Set(Entry{Name: "bun", Source: "https://bun.sh/install", ScriptSHA256: "abc123"})
	l.Set(Entry{Name: "deno", Source: "https://deno.land/install.sh", ScriptSHA256: "def456"})
	if err := l.Save(path); err != nil {
		t.Fatal(err)
	}

	back, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if back.Version != CurrentVersion {
		t.Errorf("version: got %d, want %d", back.Version, CurrentVersion)
	}
	e, ok := back.Get("bun")
	if !ok || e.ScriptSHA256 != "abc123" {
		t.Errorf("bun entry mismatch: %+v", e)
	}
	if _, ok := back.Get("nope"); ok {
		t.Error("absent name should not be found")
	}
}

func TestLoad_missingVersion(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fure.lock")
	os.WriteFile(path, []byte(`{"packages":{}}`), 0o644)
	if _, err := Load(path); err == nil {
		t.Error("expected error for lockfile without version")
	}
}

func TestLoad_unknownVersion(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fure.lock")
	os.WriteFile(path, []byte(`{"version":999,"packages":{}}`), 0o644)
	if _, err := Load(path); err == nil {
		t.Error("expected error for future lockfile version")
	}
}

func TestSaveAtomicReplacesSymlink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(dir, "fure.lock")
	if err := os.Symlink(victim, lockPath); err != nil {
		t.Fatal(err)
	}
	l := New()
	l.Set(Entry{Name: "demo", Source: "x"})
	if err := l.Save(lockPath); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != "secret" {
		t.Fatalf("Save followed symlink and clobbered victim: %q err=%v", b, err)
	}
	st, err := os.Lstat(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		t.Fatalf("lock path is not regular after Save: %v", st.Mode())
	}
	if _, err := Load(lockPath); err != nil {
		t.Fatalf("Load saved lock: %v", err)
	}
}
