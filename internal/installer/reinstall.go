package installer

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"syscall"
	"time"

	"github.com/l1c7/fure/internal/manifest"
	"github.com/l1c7/fure/internal/paths"
	"github.com/l1c7/fure/internal/uninstaller"
)

// reinstallSnapshot preserves everything needed to restore the previous
// installation if a --force reinstall fails: the previous package dir
// (manifest + backups), its index entry, and its CREATED files, symlinks
// and directories as they existed before the pre-reinstall uninstall.
type reinstallSnapshot struct {
	dir     string
	pkgSnap string
	old     *manifest.Manifest
	dirs    []savedDir
	files   []savedFile
	links   []savedLink
}

type savedDir struct {
	path string
	mode os.FileMode
}

type savedFile struct {
	path string
	snap string
	mode os.FileMode
}

type savedLink struct {
	path   string
	target string
}

func takeReinstallSnapshot(name string, old *manifest.Manifest) (*reinstallSnapshot, error) {
	dir, err := os.MkdirTemp(paths.PackagesDir(), ".rollback-"+name+"-")
	if err != nil {
		return nil, err
	}
	snap := &reinstallSnapshot{dir: dir, pkgSnap: filepath.Join(dir, "pkg"), old: old}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(dir)
		}
	}()
	if err := copyTree(paths.PackageDir(name), snap.pkgSnap); err != nil {
		return nil, fmt.Errorf("snapshot package dir: %w", err)
	}
	filesDir := filepath.Join(dir, "files")
	if err := os.MkdirAll(filesDir, 0o700); err != nil {
		return nil, err
	}
	for i, f := range old.Files {
		if f.Op != manifest.Created {
			continue
		}
		st, err := os.Lstat(f.Path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("snapshot %s: %w", f.Path, err)
		}
		switch {
		case st.IsDir():
			snap.dirs = append(snap.dirs, savedDir{path: f.Path, mode: st.Mode().Perm()})
		case st.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(f.Path)
			if err != nil {
				return nil, fmt.Errorf("snapshot symlink %s: %w", f.Path, err)
			}
			snap.links = append(snap.links, savedLink{path: f.Path, target: target})
		case st.Mode().IsRegular():
			dst := filepath.Join(filesDir, strconv.Itoa(i))
			if err := copyRegularFile(f.Path, dst, st.Mode().Perm()); err != nil {
				return nil, fmt.Errorf("snapshot %s: %w", f.Path, err)
			}
			snap.files = append(snap.files, savedFile{path: f.Path, snap: dst, mode: st.Mode().Perm()})
		default:
			// Special files (sockets/FIFOs/devices) cannot be restored
			// generically; they are unusual for install artifacts.
		}
	}
	cleanup = false
	return snap, nil
}

func (s *reinstallSnapshot) cleanup() {
	if s != nil && s.dir != "" {
		_ = os.RemoveAll(s.dir)
	}
}

// rollback removes the failed new installation and restores the previous
// package state. newManifestWritten says whether the new manifest was
// persisted (and therefore can drive an uninstall of the new artifacts).
func (s *reinstallSnapshot) rollback(name string, newManifestWritten bool) error {
	pkgDir := paths.PackageDir(name)
	var errs []string

	if newManifestWritten {
		rep, err := uninstaller.Uninstall(uninstaller.Options{
			Name:            name,
			Force:           true,
			RestoreModified: true,
			Stdout:          io.Discard,
			Stderr:          io.Discard,
		})
		if err != nil {
			return fmt.Errorf("rollback new install %q: %w", name, err)
		}
		if rep != nil && rep.StatePreserved {
			return fmt.Errorf("rollback new install %q left partial state preserved; previous snapshot kept at %s", name, s.dir)
		}
	} else if err := os.RemoveAll(pkgDir); err != nil {
		return fmt.Errorf("rollback remove new package dir: %w", err)
	}

	// Restore the old package directory (manifest + backups). The new
	// uninstall removed pkgDir; if not, fail rather than clobber it.
	if _, err := os.Lstat(pkgDir); err == nil {
		return fmt.Errorf("rollback: %s still exists after removing new install; previous snapshot kept at %s", pkgDir, s.dir)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("rollback: inspect %s: %w", pkgDir, err)
	}
	if err := os.Rename(s.pkgSnap, pkgDir); err != nil {
		if err2 := copyTree(s.pkgSnap, pkgDir); err2 != nil {
			return fmt.Errorf("rollback restore package dir: %v (copy fallback: %v)", err, err2)
		}
	}
	if err := manifest.WithIndexLock(func(idx *manifest.Index) error {
		idx.Upsert(s.old)
		return nil
	}); err != nil {
		errs = append(errs, fmt.Sprintf("restore index: %v", err))
	}

	sort.Slice(s.dirs, func(i, j int) bool { return len(s.dirs[i].path) < len(s.dirs[j].path) })
	for _, d := range s.dirs {
		mode := d.mode
		if mode == 0 {
			mode = 0o755
		}
		if err := uninstaller.EnsureDirSafe(d.path, mode); err != nil {
			errs = append(errs, fmt.Sprintf("restore dir %s: %v", d.path, err))
		}
	}
	for _, f := range s.files {
		if err := uninstaller.CopyFileSafe(f.snap, f.path); err != nil {
			errs = append(errs, fmt.Sprintf("restore file %s: %v", f.path, err))
			continue
		}
		if f.mode != 0 {
			_ = os.Chmod(f.path, f.mode)
		}
	}
	for _, l := range s.links {
		if err := uninstaller.SymlinkSafe(l.target, l.path); err != nil {
			errs = append(errs, fmt.Sprintf("restore symlink %s: %v", l.path, err))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("rollback restored previous package state with errors: %s", joinErrs(errs))
	}
	_ = manifest.AppendJournal(manifest.JournalEntry{
		Time:    time.Now().UTC(),
		Action:  "reinstall_rollback",
		Package: name,
		Note:    "reinstall failed; previous installation restored",
	})
	s.cleanup()
	return nil
}

func joinErrs(errs []string) string {
	out := ""
	for i, e := range errs {
		if i > 0 {
			out += "; "
		}
		out += e
	}
	return out
}

func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case info.IsDir():
			return os.MkdirAll(target, info.Mode().Perm())
		case info.Mode()&os.ModeSymlink != 0:
			linkTarget, err := os.Readlink(path)
			if err != nil {
				return err
			}
			return os.Symlink(linkTarget, target)
		case info.Mode().IsRegular():
			return copyRegularFile(path, target, info.Mode().Perm())
		default:
			return nil
		}
	})
}

func copyRegularFile(src, dst string, perm os.FileMode) error {
	in, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s: not a regular file", src)
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}
