package util

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
)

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
