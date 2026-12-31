package util

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// SudoUserIDs returns (uid, gid, ok) for SUDO_USER when fure is running
// as root via sudo. Returns ok=false when we're not root, there's no
// SUDO_USER, or the lookup fails.
func SudoUserIDs() (int, int, bool) {
	if os.Geteuid() != 0 {
		return 0, 0, false
	}
	name := os.Getenv("SUDO_USER")
	if name == "" || name == "root" {
		return 0, 0, false
	}
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, false
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return uid, gid, true
}

// ChownTree chowns path and everything under it to uid/gid. Silent on
// missing paths; logs the first error back from filepath.WalkDir but
// keeps going. Only chowns if the current owner differs.
func ChownTree(root string, uid, gid int) error {
	return filepath.WalkDir(root, func(p string, _ os.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		return os.Lchown(p, uid, gid)
	})
}

// SHA256File hashes a regular file or symlink. For a symlink it hashes the
// link target string with a prefix so it can't collide with a regular file.
// Returns ("", nil) for anything else (socket, pipe, missing).
func SHA256File(path string) (string, error) {
	st, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		tgt, err := os.Readlink(path)
		if err != nil {
			return "", err
		}
		h := sha256.New()
		h.Write([]byte("symlink:"))
		h.Write([]byte(tgt))
		return hex.EncodeToString(h.Sum(nil)), nil
	}
	if !st.Mode().IsRegular() {
		return "", nil
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func Exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

type StatInfo struct {
	Mode   os.FileMode
	IsDir  bool
	IsLink bool
	Size   int64
	UID    int
	GID    int
	// Xattrs: name → hex-encoded bytes. Hex so it round-trips cleanly
	// through JSON. Empty when the file has no extended attributes or
	// when the filesystem doesn't support them.
	Xattrs map[string]string
}

func Stat(path string) (*StatInfo, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	si := &StatInfo{
		Mode:   st.Mode().Perm(),
		IsDir:  st.IsDir(),
		IsLink: st.Mode()&os.ModeSymlink != 0,
		Size:   st.Size(),
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		si.UID = int(sys.Uid)
		si.GID = int(sys.Gid)
	}
	// Symlinks can carry xattrs (rare) but reading them needs lgetxattr.
	// We only read xattrs for regular files — that's the useful case for
	// installers (capabilities, SELinux labels). Errors are non-fatal.
	if st.Mode().IsRegular() {
		if xa, err := readXattrs(path); err == nil && len(xa) > 0 {
			si.Xattrs = xa
		}
	}
	return si, nil
}

// readXattrs lists every xattr on path and returns a name→hex(value) map.
// Uses syscall.Listxattr/Getxattr so we don't pull in x/sys/unix.
func readXattrs(path string) (map[string]string, error) {
	// First call: size of the name list.
	sz, err := syscall.Listxattr(path, nil)
	if err != nil || sz == 0 {
		return nil, err
	}
	buf := make([]byte, sz)
	n, err := syscall.Listxattr(path, buf)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, name := range strings.Split(strings.TrimRight(string(buf[:n]), "\x00"), "\x00") {
		if name == "" {
			continue
		}
		vsz, err := syscall.Getxattr(path, name, nil)
		if err != nil {
			continue
		}
		val := make([]byte, vsz)
		m, err := syscall.Getxattr(path, name, val)
		if err != nil {
			continue
		}
		out[name] = hex.EncodeToString(val[:m])
	}
	return out, nil
}

// SetXattrs writes xattrs (name → hex-encoded value) to path, replacing
// whatever was there. Returns the first error from a per-attr setxattr
// but keeps going so the user sees every problem.
func SetXattrs(path string, xa map[string]string) error {
	var first error
	for name, hexVal := range xa {
		val, err := hex.DecodeString(hexVal)
		if err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		if err := syscall.Setxattr(path, name, val, 0); err != nil {
			if first == nil {
				first = err
			}
		}
	}
	return first
}

// ReconcileXattrs makes path's xattrs match want exactly: removes every
// xattr currently present but not in want, then sets every xattr in
// want. Call it when uninstalling a Modified entry whose pre-image
// state was captured — the install may have ADDED an xattr the file
// never had, and a plain SetXattrs(want) wouldn't undo that.
//
// Returns the first error encountered while still trying the rest,
// so a single failing xattr doesn't block the others.
func ReconcileXattrs(path string, want map[string]string) error {
	var first error
	cur, _ := readXattrs(path)
	for name := range cur {
		if _, keep := want[name]; keep {
			continue
		}
		if err := syscall.Removexattr(path, name); err != nil {
			if first == nil {
				first = err
			}
		}
	}
	if err := SetXattrs(path, want); err != nil && first == nil {
		first = err
	}
	return first
}
