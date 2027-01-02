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
	"github.com/l1c7/fure/internal/util"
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
	// PreUID / PreGID are the file's owner at install time. Captured on
	// Modified entries whenever a pre-image snapshot ran — not only on
	// chown-specific ops — so a mode+owner change still gets both reversed.
	// -1 means "unset" (either the snapshot didn't run or we deliberately
	// skipped UID capture because the file was created by the install).
	PreUID int `json:"pre_uid,omitempty"`
	PreGID int `json:"pre_gid,omitempty"`
	// PreXattrs: xattr name → hex-encoded bytes, captured for Modified
	// regular files. Restored verbatim on uninstall. Empty map (omitted
	// here) means the file had no xattrs at install time.
	PreXattrs map[string]string `json:"pre_xattrs,omitempty"`
	IsDir     bool              `json:"is_dir,omitempty"`
	IsLink    bool              `json:"is_link,omitempty"`
	Backup    string            `json:"backup,omitempty"`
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
	InstallFailed bool `json:"install_failed,omitempty"`
	// Interrupted is true when the install was cancelled by a signal/timeout
	// before the script finished. The manifest is still written with every
	// observed change and TrackingIncomplete set, so the partial install can
	// be inspected and reversed instead of vanishing into untracked host state.
	Interrupted bool `json:"interrupted,omitempty"`
	// IoUringSeen, EvadedChecks, SideEffects are tracer signals surfaced
	// at manifest-write so uninstall can tell the user what fure did NOT
	// capture. IoUringSeen → fs ops via io_uring were invisible to the
	// tracer; the file list may be incomplete. EvadedChecks → the install
	// peeked at /proc/*/status (classic anti-debug probe) — treat the
	// script with extra suspicion. SideEffects → counts of state-changing
	// binaries the install invoked (modprobe, iptables, useradd, …) whose
	// effects fure cannot reverse.
	IoUringSeen  bool           `json:"io_uring_seen,omitempty"`
	EvadedChecks []string       `json:"evaded_checks,omitempty"`
	SideEffects  map[string]int `json:"side_effects,omitempty"`
	// SideEffectCalls is the detailed per-invocation record of state-changing
	// binaries the install ran: binary name plus its argv. Kept alongside the
	// counts map (which old manifests have but no argv) so `fure show` can
	// print the actual commands — knowing `iptables -A INPUT -p tcp --dport
	// 6379 -j ACCEPT` is more useful than "iptables×1".
	SideEffectCalls []SideEffectCall `json:"side_effect_calls,omitempty"`
	// NewListeners are TCP/UDP/Unix sockets that appeared in /proc/net
	// between pre-install and post-install snapshots. Captured by the
	// installer (not the tracer) because /proc/net is a cheap post-op diff
	// and a daemon the install spawns reports its sockets there regardless
	// of what syscalls it made.
	NewListeners []Listener `json:"new_listeners,omitempty"`
	// OutboundConnects are destinations the install dialed. Captured from
	// the tracer's connect(2) hook; deduplicated.
	OutboundConnects []OutboundConnect `json:"outbound_connects,omitempty"`
	// NewModules lists kernel modules that appeared in /proc/modules between
	// pre and post snapshots.
	NewModules []string `json:"new_modules,omitempty"`
	// NewUsers / NewGroups are line-set diffs of /etc/passwd and /etc/group
	// (just the names, not the whole entry). An empty slice means no change.
	NewUsers  []string `json:"new_users,omitempty"`
	NewGroups []string `json:"new_groups,omitempty"`
	// TrackingIncomplete is true when the install script exited while
	// traced descendants were still running. fure stops tracing them at
	// that point so the install can return promptly; anything they do
	// afterward is not in Files. Treat Files as a lower bound.
	TrackingIncomplete bool `json:"tracking_incomplete,omitempty"`
	// SpawnedDaemons are processes that were running when the install
	// script exited (from the tracer) or that the post-install /proc diff
	// found with a cmdline referencing an owned path. They may exit later;
	// use Daemon.Alive to tell whether a recorded PID is still that same
	// process. fure does not kill them on uninstall.
	SpawnedDaemons []Daemon `json:"spawned_daemons,omitempty"`
	// FileCapabilities is `path -> hex(security.capability)` for every
	// CREATED executable that got `setcap`'d during install. These grant
	// elevated privileges beyond setuid and are often missed.
	FileCapabilities map[string]string `json:"file_capabilities,omitempty"`
	Files            []File            `json:"files"`
}

// SideEffectCall is one invocation of a state-changing binary during
// install (modprobe, iptables, systemctl, ...). Argv is capped: at most
// 16 args, each at most 256 bytes.
type SideEffectCall struct {
	Name string   `json:"name"`
	Argv []string `json:"argv"`
}

// Listener describes a socket that newly appeared during install. Proto
// is one of tcp/tcp6/udp/udp6/unix. For AF_UNIX, Addr is the socket path
// and Port is 0.
type Listener struct {
	Proto string `json:"proto"`
	Addr  string `json:"addr"`
	Port  int    `json:"port,omitempty"`
}

// OutboundConnect is one destination the install dialed. DNS is set
// when the port matches the resolver (53/853). Family is inet/inet6/unix.
type OutboundConnect struct {
	Family string `json:"family"`
	Addr   string `json:"addr"`
	Port   int    `json:"port,omitempty"`
	DNS    bool   `json:"dns,omitempty"`
}

// Daemon describes a process the install left running: either a traced
// child still alive when the install script exited, or a post-install
// /proc diff match. StartTime is the kernel start time (field 22 of
// /proc/<pid>/stat), used to avoid claiming a reused PID is the same
// process. It is zero in manifests written before liveness tracking.
type Daemon struct {
	PID       int    `json:"pid"`
	StartTime uint64 `json:"start_time,omitempty"`
	Comm      string `json:"comm,omitempty"`
	Cmdline   string `json:"cmdline"`
}

// Alive reports whether this exact process (same PID and start time) is
// still running. Records without a start time return false: liveness is
// unknown, so callers must not label them "still running".
func (d Daemon) Alive() bool {
	return util.ProcessAlive(d.PID, d.StartTime)
}

// Validate checks every file entry before the uninstaller acts on it.
// Paths must be clean absolute paths (never "/" and never inside fure's
// own store), ops must be known, and Backup must be a single basename so
// a manifest can't point restore/resurrect at arbitrary files or traverse
// out of the package backup directory.
func (m *Manifest) Validate() error {
	if err := paths.ValidName(m.Name); err != nil {
		return fmt.Errorf("manifest: invalid package name: %w", err)
	}
	store := filepath.Clean(paths.DataDir())
	for i, f := range m.Files {
		if f.Path == "" || f.Path == "/" || !filepath.IsAbs(f.Path) ||
			filepath.Clean(f.Path) != f.Path || strings.ContainsRune(f.Path, 0) {
			return fmt.Errorf("manifest %q: invalid file path %q at entry %d", m.Name, f.Path, i)
		}
		if store != "/" {
			// Reject both paths inside the store and ancestors of it: a
			// forged entry targeting /root/.local/share could chmod or
			// delete an ancestor that the root-store safety checks rely on.
			if f.Path == store ||
				strings.HasPrefix(f.Path, store+string(os.PathSeparator)) ||
				strings.HasPrefix(store, f.Path+string(os.PathSeparator)) {
				return fmt.Errorf("manifest %q: entry %d targets or contains fure's own store (%s)", m.Name, i, f.Path)
			}
		}
		switch f.Op {
		case Created, Modified, Deleted:
		default:
			return fmt.Errorf("manifest %q: invalid op %q at entry %d (%s)", m.Name, f.Op, i, f.Path)
		}
		if f.Backup != "" {
			if f.Backup == "." || f.Backup == ".." ||
				filepath.Base(f.Backup) != f.Backup ||
				strings.ContainsAny(f.Backup, `/\`) ||
				strings.ContainsRune(f.Backup, 0) {
				return fmt.Errorf("manifest %q: unsafe backup name %q at entry %d", m.Name, f.Backup, i)
			}
		}
	}
	return nil
}

func (m *Manifest) Write() error {
	dir, err := paths.EnsurePackageDir(m.Name)
	if err != nil {
		return err
	}
	// Sort files by path for stable output.
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return util.WriteFileAtomic(filepath.Join(dir, "manifest.json"), b, 0o644)
}

func Load(name string) (*Manifest, error) {
	if err := paths.ValidName(name); err != nil {
		return nil, err
	}
	if err := paths.ValidateRootStore(); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(paths.PackageDir(name), "manifest.json"))
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("parse manifest %s: %w", name, err)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	if m.Name != name {
		return nil, fmt.Errorf("manifest %s: embedded name %q does not match package directory", name, m.Name)
	}
	return &m, nil
}

func Exists(name string) bool {
	if err := paths.ValidName(name); err != nil {
		return false
	}
	_, err := os.Stat(filepath.Join(paths.PackageDir(name), "manifest.json"))
	return err == nil
}

// BackupDir returns the backup directory for a package. Panics on an
// invalid name — the ValidName backstop inside paths.PackageDir
// catches it too, but surfacing it here gives a clearer stack trace
// when a caller forgets to validate first.
func BackupDir(name string) string {
	if err := paths.ValidName(name); err != nil {
		panic("manifest.BackupDir: " + err.Error())
	}
	return filepath.Join(paths.PackageDir(name), "backups")
}

// -------------- index --------------

type IndexEntry struct {
	Name               string    `json:"name"`
	Source             string    `json:"source,omitempty"`
	InstalledAt        time.Time `json:"installed_at"`
	FileCount          int       `json:"file_count"`
	InstallFailed      bool      `json:"install_failed,omitempty"`
	Interrupted        bool      `json:"interrupted,omitempty"`
	TrackingIncomplete bool      `json:"tracking_incomplete,omitempty"`
}

type Index struct {
	Packages map[string]IndexEntry `json:"packages"`
}

func LoadIndex() (*Index, error) {
	if err := paths.ValidateRootStore(); err != nil {
		return nil, err
	}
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
	if err := paths.EnsureDataDir(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(i, "", "  ")
	if err != nil {
		return err
	}
	return util.WriteFileAtomic(paths.IndexFile(), b, 0o644)
}

func (i *Index) Upsert(m *Manifest) {
	i.Packages[m.Name] = IndexEntry{
		Name:               m.Name,
		Source:             m.Source,
		InstalledAt:        m.InstalledAt,
		FileCount:          len(m.Files),
		InstallFailed:      m.InstallFailed,
		Interrupted:        m.Interrupted,
		TrackingIncomplete: m.TrackingIncomplete,
	}
}

func (i *Index) Remove(name string) { delete(i.Packages, name) }

// WithIndexLock holds an exclusive flock on index.json for the duration
// of fn, which receives a freshly loaded Index. If fn returns nil the
// index is saved; otherwise the on-disk file is left unchanged. The
// lock serializes concurrent `fure install`/`uninstall` invocations
// that would otherwise race on read-modify-write.
func WithIndexLock(fn func(*Index) error) error {
	if err := paths.EnsureDataDir(); err != nil {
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
	if err := paths.EnsureDataDir(); err != nil {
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
