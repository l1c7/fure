package util

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFileBirthTimeFreshFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "created")
	before := time.Now()
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	bt, ok := FileBirthTime(path)
	if !ok {
		t.Skip("filesystem does not expose birth time on this platform")
	}
	if bt.Before(before.Add(-2 * time.Second)) {
		t.Errorf("birth time %v predates file creation %v", bt, before)
	}
	if time.Since(bt) > time.Minute {
		t.Errorf("birth time %v is not close to now", bt)
	}
}

func TestFileBirthTimeMissing(t *testing.T) {
	if _, ok := FileBirthTime(filepath.Join(t.TempDir(), "does-not-exist")); ok {
		t.Fatal("FileBirthTime should return ok=false for a missing path")
	}
}
