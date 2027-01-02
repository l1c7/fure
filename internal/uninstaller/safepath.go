package uninstaller

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// Linux open(2)/unlinkat(2) constants that the syscall package doesn't
// export for amd64. O_PATH is the same value on every Linux architecture.
const (
	oPath            = 0x200000
	atRemovedir      = 0x200
	oNoFollowCloexec = syscall.O_NOFOLLOW | syscall.O_CLOEXEC
)

// safeParent is a pinned directory file descriptor plus the basename of
// a target inside it. All path-based uninstaller mutations walk from "/"
// with openat(..., O_NOFOLLOW|O_DIRECTORY), so a user who replaces an
// ancestor directory with a symlink can't redirect a root uninstall at
// /etc or another victim directory.
type safeParent struct {
	fd   int
	base string
	path string
}

func (p *safeParent) Close() {
	if p != nil && p.fd >= 0 {
		_ = syscall.Close(p.fd)
		p.fd = -1
	}
}

func (p *safeParent) procPath() string {
	return "/proc/self/fd/" + strconv.Itoa(p.fd)
}

// openSafeDir walks an absolute directory path component by component
// from "/" without following any symlink. Existing components are opened
// O_PATH so execute-only directories still work; missing components are
// created with mkdirat only when create is true.
func openSafeDir(path string, create bool, mode os.FileMode) (int, error) {
	if !filepath.IsAbs(path) {
		return -1, fmt.Errorf("unsafe path %q: not absolute", path)
	}
	clean := filepath.Clean(path)
	fd, err := syscall.Open("/", oPath|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, &os.PathError{Op: "open", Path: "/", Err: err}
	}
	if clean == "/" {
		return fd, nil
	}
	for _, comp := range strings.Split(strings.TrimPrefix(clean, "/"), "/") {
		if comp == "" || comp == "." || comp == ".." {
			_ = syscall.Close(fd)
			return -1, fmt.Errorf("unsafe path %q", path)
		}
		flags := oPath | syscall.O_DIRECTORY | oNoFollowCloexec
		next, err := syscall.Openat(fd, comp, flags, 0)
		if err != nil && create && errors.Is(err, syscall.ENOENT) {
			if mkErr := syscall.Mkdirat(fd, comp, uint32(mode.Perm())); mkErr != nil && !errors.Is(mkErr, syscall.EEXIST) {
				_ = syscall.Close(fd)
				return -1, &os.PathError{Op: "mkdir", Path: path, Err: mkErr}
			}
			next, err = syscall.Openat(fd, comp, flags, 0)
		}
		if err != nil {
			_ = syscall.Close(fd)
			if errors.Is(err, syscall.ELOOP) {
				return -1, fmt.Errorf("unsafe path %s: component %q is a symlink: %w", path, comp, err)
			}
			return -1, &os.PathError{Op: "open", Path: path, Err: err}
		}
		_ = syscall.Close(fd)
		fd = next
	}
	return fd, nil
}

func openSafeParent(path string, createParent bool) (*safeParent, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("unsafe path %q: not absolute", path)
	}
	clean := filepath.Clean(path)
	if clean == "/" {
		return nil, fmt.Errorf("unsafe path %q", path)
	}
	dir := filepath.Dir(clean)
	base := filepath.Base(clean)
	if base == "" || base == "." || base == ".." || strings.ContainsRune(base, '/') {
		return nil, fmt.Errorf("unsafe path %q", path)
	}
	fd, err := openSafeDir(dir, createParent, 0o755)
	if err != nil {
		return nil, err
	}
	return &safeParent{fd: fd, base: base, path: clean}, nil
}

// openFinalPinned opens the final component itself with O_PATH|O_NOFOLLOW
// and fstats it. A symlink opens as the link inode (not followed), which
// callers can reject before touching metadata or contents.
func (p *safeParent) openFinalPinned() (int, syscall.Stat_t, error) {
	var st syscall.Stat_t
	fd, err := syscall.Openat(p.fd, p.base, oPath|oNoFollowCloexec, 0)
	if err != nil {
		return -1, st, &os.PathError{Op: "open", Path: p.path, Err: err}
	}
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = syscall.Close(fd)
		return -1, st, &os.PathError{Op: "stat", Path: p.path, Err: err}
	}
	return fd, st, nil
}

func unlinkAt(dirfd int, name string, flags int) error {
	namep, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall(syscall.SYS_UNLINKAT, uintptr(dirfd), uintptr(unsafe.Pointer(namep)), uintptr(flags))
	if errno != 0 {
		return errno
	}
	return nil
}

// removeFile deletes a non-directory entry without following a final
// symlink or traversing a symlinked parent. A missing file (or missing
// parent) is treated as already removed.
func removeFile(path string) error {
	p, err := openSafeParent(path, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer p.Close()
	err = unlinkAt(p.fd, p.base, 0)
	if errors.Is(err, syscall.ENOENT) {
		return nil
	}
	if err != nil {
		return &os.PathError{Op: "remove", Path: path, Err: err}
	}
	return nil
}

// removeDir rmdir-equivalent against a pinned parent. It never follows a
// symlink in the final component (rmdir on a symlink fails ENOTDIR).
func removeDir(path string) error {
	p, err := openSafeParent(path, false)
	if err != nil {
		return err
	}
	defer p.Close()
	if err := unlinkAt(p.fd, p.base, atRemovedir); err != nil {
		return &os.PathError{Op: "rmdir", Path: path, Err: err}
	}
	return nil
}

// CopyFileSafe copies a regular file through pinned, symlink-free parent
// directories and atomically replaces dst. Exported for the installer's
// reinstall rollback snapshot restore.
func CopyFileSafe(src, dst string) error {
	return copyFileSafe(src, dst, true)
}

// EnsureDirSafe creates path and any missing parents while refusing to
// traverse symlinked ancestors.
func EnsureDirSafe(path string, mode os.FileMode) error {
	fd, err := openSafeDir(path, true, mode)
	if err != nil {
		return err
	}
	return syscall.Close(fd)
}

// SymlinkSafe creates a symlink at dst (replacing any existing non-dir
// entry) without traversing symlinked ancestors.
func SymlinkSafe(target, dst string) error {
	p, err := openSafeParent(dst, true)
	if err != nil {
		return err
	}
	defer p.Close()
	// Remove a stale file/symlink at the destination. A directory is left
	// alone so symlinkat fails rather than replacing it.
	if err := unlinkAt(p.fd, p.base, 0); err != nil && !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.EISDIR) {
		return &os.PathError{Op: "unlink", Path: dst, Err: err}
	}
	targetp, err := syscall.BytePtrFromString(target)
	if err != nil {
		return err
	}
	basep, err := syscall.BytePtrFromString(p.base)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall(syscall.SYS_SYMLINKAT,
		uintptr(unsafe.Pointer(targetp)), uintptr(p.fd), uintptr(unsafe.Pointer(basep)))
	if errno != 0 {
		return &os.PathError{Op: "symlink", Path: dst, Err: errno}
	}
	return nil
}

// copyFileSafe copies src to dst, creating dst's parent chain safely when
// createParent is true, using a temp file in the pinned destination
// directory and renameat so a pre-existing symlink at dst is replaced
// rather than followed.
func copyFileSafe(src, dst string, createParent bool) error {
	inFD, err := syscall.Open(src, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	in := os.NewFile(uintptr(inFD), src)
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s: source is not a regular file", src)
	}

	p, err := openSafeParent(dst, createParent)
	if err != nil {
		return err
	}
	defer p.Close()

	tmp, err := os.CreateTemp(p.procPath(), ".fure-restore-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(st.Mode().Perm()); err != nil {
		return err
	}
	if _, err := io.Copy(tmp, in); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	tmpBase := filepath.Base(tmpName)
	if err := syscall.Renameat(p.fd, tmpBase, p.fd, p.base); err != nil {
		return &os.PathError{Op: "rename", Path: dst, Err: err}
	}
	cleanup = false
	return nil
}

// readPinnedRegular reads at most limit bytes from the final component
// under p, refusing symlinks and non-regular files (with O_NONBLOCK so a
// FIFO swap can't hang the caller).
func readPinnedRegular(p *safeParent, limit int64) ([]byte, error) {
	fd, err := syscall.Openat(p.fd, p.base, syscall.O_RDONLY|oNoFollowCloexec|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: p.path, Err: err}
	}
	f := os.NewFile(uintptr(fd), p.path)
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", p.path)
	}
	if st.Size() > limit {
		return nil, fmt.Errorf("%s: file too large", p.path)
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s: file too large", p.path)
	}
	return b, nil
}
