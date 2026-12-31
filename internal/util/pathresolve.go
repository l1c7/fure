package util

import (
	"os"
	"path/filepath"
)

// ResolveSymlinks resolves symlinks in path. When followFinal is true, a
// symlink in the final component is followed too (the behavior of open(2),
// truncate(2), chmod(2), chown(2), and setxattr(2)). When it is false, the
// final component is left alone (the behavior of unlink(2), rename(2),
// mkdir(2), symlink(2), and lchown(2)), while symlinks in parent directories
// are still resolved.
//
// Unlike filepath.EvalSymlinks, a dangling final symlink is resolved to its
// (possibly nonexistent) target path. Openers with O_CREAT follow a dangling
// symlink and create the target, so tracking the target is what makes
// uninstall remove the file without touching the link itself.
//
// Symlink loops are bounded: after budget hops the last computable path is
// returned rather than hanging the tracer.
func ResolveSymlinks(path string, followFinal bool) string {
	if path == "" {
		return ""
	}
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	return resolveSymlinks(filepath.Clean(path), followFinal, 256)
}

func resolveSymlinks(path string, followFinal bool, budget int) string {
	if budget <= 0 {
		return filepath.Clean(path)
	}
	path = filepath.Clean(path)
	if path == "/" || path == "." {
		return path
	}
	dir, base := filepath.Dir(path), filepath.Base(path)
	if dir != path {
		rdir := resolveSymlinks(dir, true, budget-1)
		path = filepath.Join(rdir, base)
		if budget--; budget <= 0 {
			return filepath.Clean(path)
		}
	}
	if !followFinal || base == "." || base == ".." || base == "/" {
		return filepath.Clean(path)
	}
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		return filepath.Clean(path)
	}
	target, err := os.Readlink(path)
	if err != nil || target == "" {
		return filepath.Clean(path)
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(path), target)
	}
	return resolveSymlinks(target, true, budget-1)
}
