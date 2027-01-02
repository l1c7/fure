// Package lockfile is fure's answer to "same curl|bash command, different
// bytes next week". A lockfile pins the exact script hash (and optional
// signature) required for a named install. `fure install --lock foo.lock`
// refuses to proceed unless the fetched content matches.
//
// Format: JSON, one file per lockfile, forward-compatible via the top-level
// "version" field. Can hold entries for multiple packages so a project can
// commit one shared lock for all of its `fure install`s.
package lockfile

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/l1c7/fure/internal/util"
)

const CurrentVersion = 1

type Lock struct {
	Version  int              `json:"version"`
	Packages map[string]Entry `json:"packages"`
}

type Entry struct {
	Name         string `json:"name"`
	Source       string `json:"source"`        // the URL (or "file:<path>" for --from)
	ScriptSHA256 string `json:"script_sha256"` // required for a match
	SigSHA256    string `json:"sig_sha256,omitempty"`
	SignedBy     string `json:"signed_by,omitempty"` // free-text note of the keyring
}

func New() *Lock {
	return &Lock{Version: CurrentVersion, Packages: map[string]Entry{}}
}

func Load(path string) (*Lock, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var l Lock
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("parse lockfile %s: %w", path, err)
	}
	if l.Version == 0 {
		return nil, fmt.Errorf("lockfile %s: missing version field", path)
	}
	if l.Version > CurrentVersion {
		return nil, fmt.Errorf("lockfile %s: unknown version %d (this fure understands up to %d)", path, l.Version, CurrentVersion)
	}
	if l.Packages == nil {
		l.Packages = map[string]Entry{}
	}
	return &l, nil
}

func (l *Lock) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	// Atomic write via a uniquely-named sibling temp file: never truncates
	// a pre-planted symlink at path and never leaves a half-written lock.
	return util.WriteFileAtomic(path, append(b, '\n'), 0o644)
}

// Get returns the pinned entry for a name. The second return is false
// when the lockfile doesn't mention that name — the caller decides
// whether absence is a hard error (strict mode) or a free pass.
func (l *Lock) Get(name string) (Entry, bool) {
	e, ok := l.Packages[name]
	return e, ok
}

func (l *Lock) Set(e Entry) {
	l.Packages[e.Name] = e
}
