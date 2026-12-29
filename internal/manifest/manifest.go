// Package manifest is the on-disk record of what a tracked install created.
// One JSON file per package plus a top-level index.
package manifest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/l1c7/fure/internal/paths"
)

type FileOp string

const (
	Created  FileOp = "CREATED"
	Modified FileOp = "MODIFIED"
	Deleted  FileOp = "DELETED"
)

type File struct {
	Path       string `json:"path"`
	Op         FileOp `json:"op"`
	SHA256     string `json:"sha256,omitempty"`
	PreSHA256  string `json:"pre_sha256,omitempty"`
	PostSHA256 string `json:"post_sha256,omitempty"`
	Mode       string `json:"mode,omitempty"`
	// PreMode is the file's mode at install time, captured when the first
	// op seen for the path is a mode-only change (chmod/fchmodat). Used by
	// --restore-modified to revert the mode on uninstall.
	PreMode string `json:"pre_mode,omitempty"`
	IsDir   bool   `json:"is_dir,omitempty"`
	IsLink  bool   `json:"is_link,omitempty"`
	Backup  string `json:"backup,omitempty"`
	// BackupUnreliable is set when strace's post-return reporting let the
	// traced process rewrite the file before our snapshot copy ran, so the
	// "pre-image" we stored actually matches the post-install content. The
	// uninstaller refuses to restore from an unreliable backup.
	BackupUnreliable bool `json:"backup_unreliable,omitempty"`
	// ExternalOwner is set when the file belongs to another package
	// manager (dpkg/rpm/pacman). Format: "dpkg:libssl-dev" or
	// "rpm:openssl-libs". Uninstall skips files with this set and prints
	// a hint to use the native package manager.
	ExternalOwner string `json:"external_owner,omitempty"`
	// AddedLines is the list of lines appended to this file during install,
	// set for text files classified as Modified. When present, uninstall
	// removes exactly these lines from the CURRENT content instead of
	// restoring the whole-file backup — preserves user edits made between
	// install and uninstall.
	AddedLines []string `json:"added_lines,omitempty"`
}

type Manifest struct {
	Name        string    `json:"name"`
	Source      string    `json:"source,omitempty"`
	InstalledAt time.Time `json:"installed_at"`
	// ScriptSHA256 is the hash of the install script at the time of install.
	// `fure upgrade` re-fetches the Source and compares to detect drift.
	ScriptSHA256 string `json:"script_sha256,omitempty"`
	// InstallFailed is true when the install script exited non-zero. The
	// manifest is still written (so the partial install can be cleaned up)
	// but `list` surfaces the state and uninstall prints a warning.
	InstallFailed bool   `json:"install_failed,omitempty"`
	Files         []File `json:"files"`
}

func (m *Manifest) Write() error {
	dir := paths.PackageDir(m.Name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	// Sort files by path for stable output.
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "manifest.json"), b, 0o644)
}

func Load(name string) (*Manifest, error) {
	b, err := os.ReadFile(filepath.Join(paths.PackageDir(name), "manifest.json"))
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("parse manifest %s: %w", name, err)
	}
	return &m, nil
}

func Exists(name string) bool {
	_, err := os.Stat(filepath.Join(paths.PackageDir(name), "manifest.json"))
	return err == nil
}

func BackupDir(name string) string { return filepath.Join(paths.PackageDir(name), "backups") }

// -------------- index --------------

type IndexEntry struct {
	Name          string    `json:"name"`
	Source        string    `json:"source,omitempty"`
	InstalledAt   time.Time `json:"installed_at"`
	FileCount     int       `json:"file_count"`
	InstallFailed bool      `json:"install_failed,omitempty"`
}

type Index struct {
	Packages map[string]IndexEntry `json:"packages"`
}

func LoadIndex() (*Index, error) {
	b, err := os.ReadFile(paths.IndexFile())
	if err != nil {
		if os.IsNotExist(err) {
			return &Index{Packages: map[string]IndexEntry{}}, nil
		}
		return nil, err
	}
	var idx Index
	if err := json.Unmarshal(b, &idx); err != nil {
		return nil, err
	}
	if idx.Packages == nil {
		idx.Packages = map[string]IndexEntry{}
	}
	return &idx, nil
}

func (i *Index) Save() error {
	if err := os.MkdirAll(paths.DataDir(), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(i, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(paths.IndexFile(), b, 0o644)
}

func (i *Index) Upsert(m *Manifest) {
	i.Packages[m.Name] = IndexEntry{
		Name:          m.Name,
		Source:        m.Source,
		InstalledAt:   m.InstalledAt,
		FileCount:     len(m.Files),
		InstallFailed: m.InstallFailed,
	}
}

func (i *Index) Remove(name string) { delete(i.Packages, name) }

// WithIndexLock holds an exclusive flock on index.json for the duration
// of fn, which receives a freshly loaded Index. If fn returns nil the
// index is saved; otherwise the on-disk file is left unchanged. The
// lock serializes concurrent `fure install`/`uninstall` invocations
// that would otherwise race on read-modify-write.
func WithIndexLock(fn func(*Index) error) error {
	if err := os.MkdirAll(paths.DataDir(), 0o755); err != nil {
		return err
	}
	lockPath := paths.IndexFile() + ".lock"
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("flock %s: %w", lockPath, err)
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)

	idx, err := LoadIndex()
	if err != nil {
		return err
	}
	if err := fn(idx); err != nil {
		return err
	}
	return idx.Save()
}

// ListSorted returns index entries ordered by install time, newest first.
func (i *Index) ListSorted() []IndexEntry {
	out := make([]IndexEntry, 0, len(i.Packages))
	for _, e := range i.Packages {
		out = append(out, e)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].InstalledAt.After(out[b].InstalledAt) })
	return out
}

// -------------- history journal --------------

// JournalEntry is one row of the state-change log. Appended to
// $FURE_HOME/history.jsonl by install/uninstall/upgrade/clean/gc.
type JournalEntry struct {
	Time    time.Time `json:"time"`
	Action  string    `json:"action"` // install | install_failed | uninstall | upgrade | clean | gc
	Package string    `json:"package"`
	Source  string    `json:"source,omitempty"`
	Script  string    `json:"script_sha256,omitempty"`
	Files   int       `json:"files,omitempty"`
	Note    string    `json:"note,omitempty"`
}

func journalPath() string { return filepath.Join(paths.DataDir(), "history.jsonl") }

// AppendJournal appends e as one JSON line. Errors are non-fatal — a
// missing journal entry is annoying, not a reason to fail the whole op.
func AppendJournal(e JournalEntry) error {
	if err := os.MkdirAll(paths.DataDir(), 0o755); err != nil {
		return err
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(journalPath(), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(b, '\n'))
	return err
}

// LoadJournal reads every entry. Returned in file order (oldest first);
// CLI reverses for display.
func LoadJournal() ([]JournalEntry, error) {
	b, err := os.ReadFile(journalPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []JournalEntry
	for _, line := range strings.Split(string(b), "\n") {
		if line == "" {
			continue
		}
		var e JournalEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}
