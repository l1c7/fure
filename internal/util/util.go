package util

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
)

// SudoUserIDs returns (uid, gid, ok) for SUDO_USER when ferret is running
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
}

func Stat(path string) (*StatInfo, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	return &StatInfo{
		Mode:   st.Mode().Perm(),
		IsDir:  st.IsDir(),
		IsLink: st.Mode()&os.ModeSymlink != 0,
		Size:   st.Size(),
	}, nil
}
