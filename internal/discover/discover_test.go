package discover

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/l1c7/fure/internal/manifest"
)

// TestScanFindsPlantedInstall builds a bun-style layout in a temp HOME
// and verifies Scan picks it up with its root dir, executable path,
// and dotfile marker blocks. This is the primary happy path for the
// adopt flow; regressions here break retroactive management entirely.
func TestScanFindsPlantedInstall(t *testing.T) {
	home := t.TempDir()
	if err := os.Setenv("FURE_HOME", filepath.Join(home, "fure")); err != nil {
		t.Fatal(err)
	}
	defer os.Unsetenv("FURE_HOME")

	// bun's actual on-disk shape: ~/.bun/bin/bun, with rc-file edits.
	bin := filepath.Join(home, ".bun", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "bun"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// .bashrc with a single bun block, surrounded by user content.
	bashrc := "alias ll='ls -la'\n\n# bun\nexport BUN_INSTALL=\"$HOME/.bun\"\nexport PATH=\"$BUN_INSTALL/bin:$PATH\"\n\nalias gs='git status'\n"
	if err := os.WriteFile(filepath.Join(home, ".bashrc"), []byte(bashrc), 0o644); err != nil {
		t.Fatal(err)
	}
	// .zshrc with TWO non-contiguous bun blocks (completions + PATH).
	// Regression test for the multi-block marker fix.
	zshrc := "setopt AUTO_CD\n\n# bun completions\n[ -s \"$HOME/.bun/_bun\" ] && source \"$HOME/.bun/_bun\"\n\nexport EDITOR=vim\n\nexport BUN_INSTALL=\"$HOME/.bun\"\nexport PATH=\"$BUN_INSTALL/bin:$PATH\"\n"
	if err := os.WriteFile(filepath.Join(home, ".zshrc"), []byte(zshrc), 0o644); err != nil {
		t.Fatal(err)
	}

	got := Scan(home)
	var bun *Discovery
	for i := range got {
		if got[i].Entry.Name == "bun" {
			bun = &got[i]
			break
		}
	}
	if bun == nil {
		t.Fatalf("Scan did not find bun; got %d discoveries", len(got))
	}
	if len(bun.FoundRoots) == 0 {
		t.Error("FoundRoots empty — should include ~/.bun")
	}
	if bun.ExecutableAt == "" {
		t.Error("ExecutableAt empty — should point at ~/.bun/bin/bun")
	}
	// Two dotfiles should be modified: .bashrc (1 block) + .zshrc (2 blocks),
	// total 3 DotfileMod entries.
	if len(bun.DotfileMods) != 3 {
		t.Errorf("DotfileMods = %d, want 3 (1 bashrc + 2 zshrc blocks); got %+v",
			len(bun.DotfileMods), bun.DotfileMods)
	}
	zshBlocks := 0
	for _, m := range bun.DotfileMods {
		if filepath.Base(m.Path) == ".zshrc" {
			zshBlocks++
		}
	}
	if zshBlocks != 2 {
		t.Errorf("expected 2 zshrc blocks (completions + PATH), got %d", zshBlocks)
	}
}

// TestBuildManifestKeepsMultipleBlocks confirms a Discovery with
// multiple DotfileMod entries for the same path produces multiple
// manifest.Modified entries, so the uninstaller's line-level revert
// can strip each block independently.
func TestBuildManifestKeepsMultipleBlocks(t *testing.T) {
	d := &Discovery{
		Entry:        Entry{Name: "fake", Homepage: "https://example.com"},
		ExecutableAt: "/tmp/fake/bin/fake",
		Files:        []string{"/tmp/fake/bin/fake"},
		Dirs:         []string{"/tmp/fake"},
		DotfileMods: []DotfileMod{
			{Path: "/root/.zshrc", AddedLines: []string{"# fake block 1"}},
			{Path: "/root/.zshrc", AddedLines: []string{"# fake block 2"}},
		},
	}
	m := d.BuildManifest()
	zshModified := 0
	for _, f := range m.Files {
		if f.Path == "/root/.zshrc" && f.Op == manifest.Modified {
			zshModified++
		}
	}
	if zshModified != 2 {
		t.Errorf("BuildManifest should emit 2 Modified entries for 2 DotfileMods on the same path; got %d", zshModified)
	}
}
