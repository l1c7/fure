// Package uninstaller reverses a tracked install: delete CREATED files,
// optionally restore MODIFIED/DELETED ones, refuse on drift unless forced.
package uninstaller

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ferret/ferret/internal/manifest"
	"github.com/ferret/ferret/internal/paths"
	"github.com/ferret/ferret/internal/tracker"
	"github.com/ferret/ferret/internal/util"
)

type Options struct {
	Name            string
	RestoreModified bool
	Force           bool // ignore drift, proceed anyway
	DryRun          bool
	Stdout          io.Writer
	Stderr          io.Writer
}

type Report struct {
	DeletedFiles    []string
	PrunedDirs      []string
	DirsKept        []string // created by install, left behind because non-empty
	Restored        []string
	SkippedModified []string
	Drift           []string
	Missing         []string
	Errors          []string
}

func Uninstall(opts Options) (*Report, error) {
	if opts.Name == "" {
		return nil, errors.New("uninstall: name is required")
	}
	m, err := manifest.Load(opts.Name)
	if err != nil {
		return nil, fmt.Errorf("load manifest: %w", err)
	}

	rep := &Report{}

	// Drift pass first. A file is "drifted" if its current content differs
	// from the recorded SHA for CREATED or from PostSHA256 for MODIFIED.
	// Missing files are noted separately (not drift).
	for _, f := range m.Files {
		if f.IsDir {
			continue
		}
		if !util.Exists(f.Path) {
			if f.Op == manifest.Created {
				rep.Missing = append(rep.Missing, f.Path)
			}
			continue
		}
		var expected string
		switch f.Op {
		case manifest.Created:
			expected = f.SHA256
		case manifest.Modified:
			expected = f.PostSHA256
		}
		if expected == "" {
			continue
		}
		cur, _ := util.SHA256File(f.Path)
		if cur != "" && cur != expected {
			rep.Drift = append(rep.Drift, f.Path)
		}
	}

	if len(rep.Drift) > 0 && !opts.Force {
		fmt.Fprintf(opts.Stderr, "ferret: refusing to uninstall — %d file(s) changed since install:\n", len(rep.Drift))
		for _, p := range rep.Drift {
			fmt.Fprintf(opts.Stderr, "  drift: %s\n", p)
		}
		fmt.Fprintln(opts.Stderr, "re-run with --force to proceed anyway")
		return rep, errors.New("drift detected")
	}

	// Process files deepest-first so parent dirs become empty before we rmdir.
	var createdDirs []string
	files := make([]manifest.File, len(m.Files))
	copy(files, m.Files)
	sort.Slice(files, func(i, j int) bool {
		return len(files[i].Path) > len(files[j].Path)
	})

	for _, f := range files {
		switch f.Op {
		case manifest.Created:
			if f.IsDir {
				createdDirs = append(createdDirs, f.Path)
				continue
			}
			if opts.DryRun {
				rep.DeletedFiles = append(rep.DeletedFiles, f.Path)
				continue
			}
			if err := removeFile(f.Path); err != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("remove %s: %v", f.Path, err))
			} else {
				rep.DeletedFiles = append(rep.DeletedFiles, f.Path)
			}
		case manifest.Modified:
			if !opts.RestoreModified {
				rep.SkippedModified = append(rep.SkippedModified, f.Path)
				continue
			}
			if f.BackupUnreliable {
				rep.Errors = append(rep.Errors, fmt.Sprintf("restore %s: backup is unreliable (tracer race; pre-image lost)", f.Path))
				rep.SkippedModified = append(rep.SkippedModified, f.Path)
				continue
			}
			if f.Backup == "" {
				rep.Errors = append(rep.Errors, fmt.Sprintf("restore %s: no backup recorded", f.Path))
				continue
			}
			if opts.DryRun {
				rep.Restored = append(rep.Restored, f.Path)
				continue
			}
			src := filepath.Join(manifest.BackupDir(opts.Name), f.Backup)
			if err := tracker.CopyFile(src, f.Path); err != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("restore %s: %v", f.Path, err))
			} else {
				rep.Restored = append(rep.Restored, f.Path)
			}
		case manifest.Deleted:
			if !opts.RestoreModified {
				continue
			}
			if f.Backup == "" {
				rep.Errors = append(rep.Errors, fmt.Sprintf("resurrect %s: no backup", f.Path))
				continue
			}
			if opts.DryRun {
				rep.Restored = append(rep.Restored, f.Path)
				continue
			}
			src := filepath.Join(manifest.BackupDir(opts.Name), f.Backup)
			if err := os.MkdirAll(filepath.Dir(f.Path), 0o755); err != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("resurrect %s: %v", f.Path, err))
				continue
			}
			if err := tracker.CopyFile(src, f.Path); err != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("resurrect %s: %v", f.Path, err))
			} else {
				rep.Restored = append(rep.Restored, f.Path)
			}
		}
	}

	// Prune created dirs bottom-up, only if empty.
	sort.Slice(createdDirs, func(i, j int) bool {
		return len(createdDirs[i]) > len(createdDirs[j])
	})
	for _, d := range createdDirs {
		if opts.DryRun {
			// In dry-run we optimistically count as prunable; may be inaccurate
			// if other files prevent removal at real run time.
			rep.PrunedDirs = append(rep.PrunedDirs, d)
			continue
		}
		if err := os.Remove(d); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			if strings.Contains(err.Error(), "not empty") || strings.Contains(err.Error(), "directory not empty") {
				rep.DirsKept = append(rep.DirsKept, d)
				continue
			}
			rep.Errors = append(rep.Errors, fmt.Sprintf("rmdir %s: %v", d, err))
		} else {
			rep.PrunedDirs = append(rep.PrunedDirs, d)
		}
	}

	if !opts.DryRun {
		if err := os.RemoveAll(paths.PackageDir(opts.Name)); err != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("remove package dir: %v", err))
		}
		if idx, err := manifest.LoadIndex(); err == nil {
			idx.Remove(opts.Name)
			_ = idx.Save()
		}
	}

	verb := "uninstalled"
	if opts.DryRun {
		verb = "would uninstall"
	}
	fmt.Fprintf(opts.Stdout,
		"ferret: %s %q — %d files deleted, %d dirs pruned, %d dirs kept (non-empty), %d modified skipped, %d restored, %d errors\n",
		verb, opts.Name,
		len(rep.DeletedFiles), len(rep.PrunedDirs), len(rep.DirsKept),
		len(rep.SkippedModified), len(rep.Restored), len(rep.Errors),
	)

	if len(rep.DirsKept) > 0 {
		fmt.Fprintln(opts.Stdout, "directories kept (contained untracked files or modifieds):")
		for _, d := range rep.DirsKept {
			fmt.Fprintf(opts.Stdout, "  %s\n", d)
		}
	}
	if len(rep.SkippedModified) > 0 && !opts.RestoreModified {
		fmt.Fprintln(opts.Stdout, "modified files left in place (re-run with --restore-modified to revert):")
		for _, p := range rep.SkippedModified {
			fmt.Fprintf(opts.Stdout, "  %s\n", p)
		}
	}
	for _, e := range rep.Errors {
		fmt.Fprintf(opts.Stderr, "  error: %s\n", e)
	}
	return rep, nil
}

func removeFile(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if st.IsDir() {
		return os.Remove(path)
	}
	return os.Remove(path)
}
