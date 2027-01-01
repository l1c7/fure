//go:build !linux || !amd64

package util

import "time"

// FileBirthTime is only implemented on linux/amd64 via statx(2).
func FileBirthTime(path string) (time.Time, bool) {
	return time.Time{}, false
}
