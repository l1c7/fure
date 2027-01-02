// Package installer fetches an install script, runs it under the tracker,
// and writes the resulting manifest.
package installer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/l1c7/fure/internal/lockfile"
	"github.com/l1c7/fure/internal/manifest"
	"github.com/l1c7/fure/internal/paths"
	"github.com/l1c7/fure/internal/pkgowner"
	"github.com/l1c7/fure/internal/prescan"
	"github.com/l1c7/fure/internal/sysobs"
	"github.com/l1c7/fure/internal/tracker"
	"github.com/l1c7/fure/internal/uninstaller"
	"github.com/l1c7/fure/internal/util"
	"github.com/l1c7/fure/internal/vt"
)

type Options struct {
	Name     string
	URL      string // either URL or File must be set
	File     string
	Review   bool          // page the script and confirm
	Yes      bool          // skip confirmation
	Force    bool          // if package exists, uninstall it first
	NoVT     bool          // skip VirusTotal check even if an API key is set
	VTUpload bool          // if hash is unknown to VT, upload the file for fresh analysis
	Timeout  time.Duration // kill the install if it exceeds this; 0 = unlimited
	Shell    string
	ExtraEnv []string

	// ExpectedSHA256 pins the fetched script's hash. If the body hashes
	// to anything else the install is refused — closes the "user reviewed
	// the URL in a browser, server now serves different bytes" window.
	ExpectedSHA256 string
	// SigURL / SigFile: a detached GPG signature over the install script.
	// If either is set, fure verifies with `gpg --verify` before running
	// anything. Keyring defaults to the user's default; override with Keyring.
	SigURL  string
	SigFile string
	Keyring string
	// JSON emits a single structured record on stdout on success/failure
	// in place of the usual chatty output. Human lines still go to stderr.
	JSON bool

	// LockPath points at a fure.lock. When set, if the lockfile has an
	// entry for Name, the fetched script's hash must match. A lockfile
	// without an entry for Name is tolerated (install writes it); a
	// lockfile *with* an entry that doesn't match is a hard refusal.
	LockPath string

	Stdout io.Writer
	Stderr io.Writer
	Stdin  io.Reader
}

func Install(opts Options) error {
	if opts.Name == "" {
		return errors.New("install: name is required")
	}
	// Validate here too, not just in the CLI: callers of the API may pass
	// an arbitrary string, and paths.PackageDir panics on invalid names.
	if err := paths.ValidName(opts.Name); err != nil {
		return fmt.Errorf("install: %w", err)
	}
	// Install sets up a cancellable context on SIGINT/SIGTERM. Ctrl-C
	// propagates through tracker.Run (which kills the install's process
	// group), Install returns, and our deferred pkgDir cleanup fires —
	// instead of the default signal behavior which exits without defers.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if opts.URL == "" && opts.File == "" {
		return errors.New("install: provide a URL or --from file")
	}
	if opts.URL != "" && opts.File != "" {
		return errors.New("install: pass only one of URL or --from")
	}
	// Download + validate into a staging directory BEFORE touching the
	// existing install. A failed download, a hash/sig/VT reject, or a
	// user "no" at the confirm prompt leaves the current package
	// untouched. Only once every pre-run check passes do we uninstall
	// the old one and rename staging into place.
	oldExists := manifest.Exists(opts.Name)
	if oldExists && !opts.Force {
		return fmt.Errorf("install: package %q already exists; pass --force to reinstall", opts.Name)
	}
	if err := paths.EnsureLayout(); err != nil {
		return err
	}

	// Staging dir is a sibling of the real package dir, so the final
	// os.Rename is same-filesystem and atomic. Name starts with `.`
	// so `fure list` (which skips dot entries) ignores it.
	stagingDir, err := os.MkdirTemp(paths.PackagesDir(), ".staging-"+opts.Name+"-")
	if err != nil {
		return err
	}
	promoted := false
	defer func() {
		if !promoted {
			os.RemoveAll(stagingDir)
		}
	}()

	// Everything below uses stagingDir. After validation we rename to
	// the real package dir and keep using that path.
	scriptPath := filepath.Join(stagingDir, "install.sh")
	pkgDir := stagingDir
	_ = pkgDir // overwritten after promotion; referenced later
	manifestWritten := false
	defer func() {
		// Final package-dir cleanup if the manifest never got written
		// AFTER promotion. Pre-promotion cleanup is handled by the
		// staging defer above.
		if promoted && !manifestWritten {
			os.RemoveAll(paths.PackageDir(opts.Name))
		}
	}()

	apiKey := os.Getenv("FURE_VT_API_KEY")
	vtEnabled := !opts.NoVT && apiKey != ""

	// Pre-fetch URL check: ask VT whether the install URL itself is known
	// before we download a single byte. Cheap, same rate-limit bucket as
	// the hash check — no reason to skip it.
	if vtEnabled && opts.URL != "" {
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		if vtRes, _ := vt.CheckURL(ctx, apiKey, opts.URL); vtRes != nil {
			if vtRes.IsBlocker() {
				fmt.Fprintf(opts.Stdout, "fure: URL check — %s\n", vtRes.Format())
				if !opts.Yes {
					if !confirm(opts.Stdin, opts.Stdout, "VirusTotal flagged this URL — download anyway?") {
						cancel()
						return errors.New("aborted by user after VT URL warning")
					}
				}
			} else if vtRes.Verdict == vt.VerdictMalicious || vtRes.Verdict == vt.VerdictSuspicious {
				// already handled
			} else if vtRes.Verdict != vt.VerdictUnknown && vtRes.Verdict != vt.VerdictUnavailable {
				fmt.Fprintf(opts.Stdout, "fure: URL check — %s\n", vtRes.Format())
			}
		}
		cancel()
	}

	if opts.URL != "" {
		if err := fetch(opts.URL, scriptPath); err != nil {
			return fmt.Errorf("fetch %s: %w", opts.URL, err)
		}
	} else {
		if err := copyFileLocal(opts.File, scriptPath); err != nil {
			return fmt.Errorf("copy %s: %w", opts.File, err)
		}
	}

	// Hash the fetched script and show it to the user — gives them a real
	// identifier to paste into VT or compare against upstream.
	scriptHash, _ := util.SHA256File(scriptPath)
	if scriptHash != "" {
		fmt.Fprintf(opts.Stdout, "fure: script sha256 = %s\n", scriptHash)
	}

	// Expected-hash pin. Closes the TOCTOU window where the user has
	// reviewed the URL's content elsewhere but the server now serves
	// different bytes. If the hash doesn't match, nothing runs.
	expected := opts.ExpectedSHA256
	if opts.LockPath != "" {
		lock, err := lockfile.Load(opts.LockPath)
		if err != nil {
			return fmt.Errorf("lockfile: %w", err)
		}
		if entry, ok := lock.Get(opts.Name); ok {
			if expected != "" && !strings.EqualFold(expected, entry.ScriptSHA256) {
				return fmt.Errorf("lockfile and --expected-sha256 disagree for %q", opts.Name)
			}
			expected = entry.ScriptSHA256
			fmt.Fprintf(opts.Stdout, "fure: lockfile %s pins %q to %s\n", opts.LockPath, opts.Name, entry.ScriptSHA256)
		}
	}
	if expected != "" {
		if scriptHash == "" {
			return fmt.Errorf("cannot verify expected script hash: script could not be hashed")
		}
		if !strings.EqualFold(scriptHash, expected) {
			return fmt.Errorf("script hash mismatch: got %s, expected %s",
				scriptHash, expected)
		}
	}

	// Detached GPG signature verification. If --sig points at a file or a
	// URL, fetch the signature next to the script and verify both before
	// running anything. --keyring overrides the default user keyring.
	if opts.SigURL != "" || opts.SigFile != "" {
		sigPath := filepath.Join(pkgDir, "install.sh.sig")
		if opts.SigURL != "" {
			if err := fetch(opts.SigURL, sigPath); err != nil {
				return fmt.Errorf("fetch signature %s: %w", opts.SigURL, err)
			}
		} else {
			if err := copyFileLocal(opts.SigFile, sigPath); err != nil {
				return fmt.Errorf("copy signature %s: %w", opts.SigFile, err)
			}
		}
		if err := verifyGPG(scriptPath, sigPath, opts.Keyring, opts.Stdout); err != nil {
			return fmt.Errorf("gpg verify: %w", err)
		}
		fmt.Fprintln(opts.Stdout, "fure: gpg signature verified")
	}

	// VirusTotal file lookup. Blocks install on malicious/suspicious unless
	// the user confirms. If the hash is unknown AND --vt-upload is set, we
	// upload the script and poll for a fresh analysis (slow — 30–120s).
	if !opts.NoVT && scriptHash != "" {
		if apiKey == "" {
			fmt.Fprintf(opts.Stdout, "fure: VT not checked (no FURE_VT_API_KEY). Check manually: https://www.virustotal.com/gui/file/%s\n", scriptHash)
		} else {
			lookupCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			vtRes, _ := vt.Check(lookupCtx, apiKey, scriptHash)
			cancel()
			if vtRes != nil {
				fmt.Fprintln(opts.Stdout, vtRes.Format())
				if vtRes.Verdict == vt.VerdictUnknown && opts.VTUpload {
					vtRes = uploadAndWait(ctx, apiKey, scriptPath, opts.Stdout)
					if vtRes != nil {
						fmt.Fprintln(opts.Stdout, vtRes.Format())
					}
				}
				if vtRes != nil && vtRes.IsBlocker() && !opts.Yes {
					if !confirm(opts.Stdin, opts.Stdout, "VirusTotal flagged this file — run it anyway?") {
						return errors.New("aborted by user after VT warning")
					}
				}
			}
		}
	}

	if opts.Review {
		if err := review(scriptPath, opts.Stdout); err != nil {
			return err
		}
		if !opts.Yes {
			if !confirm(opts.Stdin, opts.Stdout, "Run this install script?") {
				return errors.New("aborted")
			}
		}
	} else if !opts.Yes {
		fmt.Fprintf(opts.Stdout, "fure: about to run %s under tracking.\n", scriptPath)
		if !confirm(opts.Stdin, opts.Stdout, "Proceed?") {
			return errors.New("aborted")
		}
	}

	shell := opts.Shell
	if shell == "" {
		shell = "bash"
	}

	// Sudo policy: if the script contains sudo/doas/pkexec, a non-root fure
	// can't follow the setuid escalation (kernel refuses PTRACE across setuid
	// boundaries), so half the install would be untracked. Refuse up front
	// and tell the user to re-run as root. If fure itself is root, in-script
	// sudo is a no-op and the tracer sees everything.
	if usesSudo, hit := scriptUsesSudo(scriptPath); usesSudo && os.Geteuid() != 0 {
		return fmt.Errorf("install: this script invokes %s on its own, which would escape the tracer;\n"+
			"  re-run as:  sudo fure install %s %s\n"+
			"  (fure running as root follows all children and keeps your HOME intact)",
			hit, opts.Name, func() string {
				if opts.URL != "" {
					return opts.URL
				}
				return "--from " + opts.File
			}())
	}

	// Every pre-run check has passed. Now it's safe to tear down the
	// old install (if --force) and promote the staging directory to
	// the real package directory. From here on, pkgDir and scriptPath
	// point at the real locations.
	//
	// A reinstall is made reversible: snapshot the previous package
	// (manifest, backups, CREATED files/links/dirs) first so a failed or
	// interrupted replacement can be withdrawn and the old install
	// restored instead of leaving the machine with neither working.
	var reinstall *reinstallSnapshot
	if oldExists {
		oldM, err := manifest.Load(opts.Name)
		if err != nil {
			return fmt.Errorf("load existing manifest for rollback: %w", err)
		}
		reinstall, err = takeReinstallSnapshot(opts.Name, oldM)
		if err != nil {
			return fmt.Errorf("prepare reinstall rollback: %w", err)
		}
	}
	keepSnapshot := false
	defer func() {
		if reinstall != nil && !keepSnapshot {
			reinstall.cleanup()
		}
	}()
	rollbackReinstall := func(newManifestWritten bool) error {
		if reinstall == nil {
			return nil
		}
		if err := reinstall.rollback(opts.Name, newManifestWritten); err != nil {
			keepSnapshot = true
			return err
		}
		reinstall = nil
		return nil
	}
	if oldExists {
		fmt.Fprintf(opts.Stdout, "fure: %q exists — uninstalling before reinstall\n", opts.Name)
		rep, err := uninstaller.Uninstall(uninstaller.Options{
			Name:   opts.Name,
			Force:  true, // ignore drift during a reinstall
			Stdout: opts.Stdout,
			Stderr: opts.Stderr,
		})
		if err != nil {
			rbErr := rollbackReinstall(false)
			if rbErr != nil {
				return fmt.Errorf("pre-reinstall uninstall: %v (rollback failed: %v)", err, rbErr)
			}
			return fmt.Errorf("pre-reinstall uninstall: %w (previous installation restored)", err)
		}
		if rep != nil && rep.StatePreserved {
			rbErr := rollbackReinstall(false)
			if rbErr != nil {
				return fmt.Errorf("pre-reinstall uninstall of %q had errors (rollback failed: %v)", opts.Name, rbErr)
			}
			return fmt.Errorf("pre-reinstall uninstall of %q had errors; previous installation restored", opts.Name)
		}
	}
	realPkgDir := paths.PackageDir(opts.Name)
	if err := os.Rename(stagingDir, realPkgDir); err != nil {
		rbErr := rollbackReinstall(false)
		if rbErr != nil {
			return fmt.Errorf("promote staging dir: %v (rollback failed: %v)", err, rbErr)
		}
		if oldExists {
			return fmt.Errorf("promote staging dir: %w (previous installation restored)", err)
		}
		return fmt.Errorf("promote staging dir: %w", err)
	}
	promoted = true
	pkgDir = realPkgDir
	scriptPath = filepath.Join(pkgDir, "install.sh")

	// Resolve the "effective" home: SUDO_USER's home when we're root via sudo,
	// otherwise $HOME. This keeps prescan, the install child's $HOME, and
	// fure's own data dir all in sync regardless of whether the user ran
	// `sudo -E fure` or plain `sudo fure`.
	installerHome := paths.EffectiveHome()
	childEnv := os.Environ()
	if os.Geteuid() == 0 {
		if sudoUser := os.Getenv("SUDO_USER"); sudoUser != "" && sudoUser != "root" {
			childEnv = replaceEnv(childEnv, "HOME", installerHome)
			childEnv = replaceEnv(childEnv, "USER", sudoUser)
			childEnv = replaceEnv(childEnv, "LOGNAME", sudoUser)
			fmt.Fprintf(opts.Stdout, "fure: root mode — install HOME=%s (user: %s)\n", installerHome, sudoUser)
			fmt.Fprintf(opts.Stdout, "fure: manifest will be at %s\n", paths.PackageDir(opts.Name))
		}
	}

	logPath := filepath.Join(pkgDir, "install.log")
	backupDir := manifest.BackupDir(opts.Name)

	// Pre-scan shell-rc dotfiles before the install touches them. This gives
	// us a race-free pre-image for the paths installers most often rewrite.
	prescanMap, err := prescan.Run(installerHome, backupDir)
	if err != nil {
		fmt.Fprintf(opts.Stderr, "fure: prescan warning: %v (continuing)\n", err)
	}
	trackerPrescan := make(map[string]*tracker.PrescanEntry, len(prescanMap))
	for p, e := range prescanMap {
		// Every new field added to prescan.Entry MUST be forwarded
		// here. Dropping ModeBits/UID/GID/Xattrs silently sinks the
		// tracer's PreMode stamp to 0 (string form "00"), which
		// uninstall --restore-modified then applies as chmod(path,
		// 0000). ReconcileXattrs(path, nil) also strips every
		// xattr on top. Regression test:
		// TestRestoreDotfilePreservesMode.
		trackerPrescan[p] = &tracker.PrescanEntry{
			Exists:           e.Exists,
			SHA256:           e.SHA256,
			Mode:             e.Mode,
			ModeBits:         e.ModeBits,
			IsDir:            e.IsDir,
			IsLink:           e.IsLink,
			UID:              e.UID,
			GID:              e.GID,
			Xattrs:           e.Xattrs,
			Backup:           e.Backup,
			BackupUnreliable: e.BackupUnreliable,
		}
	}

	if opts.Timeout > 0 {
		fmt.Fprintf(opts.Stdout, "fure: running %s %s (tracking enabled, timeout %s)\n", shell, scriptPath, opts.Timeout)
	} else {
		fmt.Fprintf(opts.Stdout, "fure: running %s %s (tracking enabled)\n", shell, scriptPath)
	}

	// Pre-install system snapshot: listeners, kernel modules, user/group
	// lists, and the current pid set. Diffed against a post-install
	// snapshot to catch state changes the tracer can't see per-syscall
	// (daemons opened via io_uring, modules loaded by modprobe through
	// kernel-side allocation, users added by a subprocess we didn't
	// catch argv for, etc.).
	preSys := sysobs.Take()

	res, err := tracker.Run(tracker.Options{
		Command: []string{shell, scriptPath},
		Stdout:  opts.Stdout,
		Stderr:  opts.Stderr,
		LogPath: logPath,
		Env:     childEnv,
		Timeout: opts.Timeout,
		Ctx:     ctx,
		Prescan: trackerPrescan,
	}, backupDir)
	if err != nil {
		rbErr := rollbackReinstall(false)
		if rbErr != nil {
			return fmt.Errorf("tracker: %v (rollback failed: %v)", err, rbErr)
		}
		if oldExists {
			return fmt.Errorf("tracker: %w (previous installation restored)", err)
		}
		return fmt.Errorf("tracker: %w", err)
	}
	interrupted := ctx.Err() != nil
	if res.ExitErr != nil && strings.Contains(res.ExitErr.Error(), "interrupted") {
		interrupted = true
	}
	if interrupted && res.ExitErr == nil {
		if ctx.Err() != nil {
			res.ExitErr = fmt.Errorf("install interrupted (%v)", ctx.Err())
		} else {
			res.ExitErr = errors.New("install interrupted")
		}
	}

	// Post-install snapshot + diff. Daemon detection uses the set of
	// paths the install created so we only flag processes whose cmdline
	// actually references something fure dropped.
	postSys := sysobs.Take()
	newListeners, newModules, newUsers, newGroups := sysobs.Diff(preSys, postSys)
	ownedPaths := map[string]bool{}
	for _, f := range res.Files {
		if f.Op == manifest.Created && !f.IsDir {
			ownedPaths[f.Path] = true
		}
	}
	// Daemons come from two sources:
	//   (a) Tracees still alive when the install script exited. The
	//       tracer records and detaches them (res.SpawnedDaemons) and
	//       sets res.TrackingIncomplete because their later syscalls are
	//       no longer observed.
	//   (b) The sysobs post-snapshot also spots a pid reparented to init
	//       whose cmdline references an owned path — useful when a
	//       service manager launched it outside our tracee tree.
	// Merge; dedupe by pid.
	daemons := sysobs.SpawnedDaemons(preSys, ownedPaths)
	seenDaemons := map[int]bool{}
	for _, d := range daemons {
		seenDaemons[d.PID] = true
	}
	for _, d := range res.SpawnedDaemons {
		if !seenDaemons[d.PID] {
			daemons = append(daemons, d)
			seenDaemons[d.PID] = true
		}
	}
	// File capabilities: scan every CREATED executable for the xattr.
	var capCandidates []string
	for _, f := range res.Files {
		if f.Op != manifest.Created || f.IsDir || f.IsLink {
			continue
		}
		// Mode is stored as octal string "0755"; cheap to check the
		// x bits rather than parse.
		if strings.ContainsAny(f.Mode, "1357") {
			capCandidates = append(capCandidates, f.Path)
		}
	}
	fileCaps := sysobs.FileCapabilities(capCandidates)

	m := &manifest.Manifest{
		Name:               opts.Name,
		Source:             opts.URL,
		InstalledAt:        time.Now().UTC(),
		ScriptSHA256:       scriptHash,
		InstallFailed:      res.ExitErr != nil,
		Interrupted:        interrupted,
		TrackingIncomplete: res.TrackingIncomplete || interrupted,
		IoUringSeen:        res.IoUringSeen,
		EvadedChecks:       res.EvadedChecks,
		SideEffects:        res.SideEffects,
		SideEffectCalls:    res.SideEffectCalls,
		NewListeners:       newListeners,
		OutboundConnects:   res.OutboundConnects,
		NewModules:         newModules,
		NewUsers:           newUsers,
		NewGroups:          newGroups,
		SpawnedDaemons:     daemons,
		FileCapabilities:   fileCaps,
		Files:              res.Files,
	}

	// Surface the signals immediately — the user should hear about io_uring
	// or anti-debug probes before `fure list` ever runs.
	if res.IoUringSeen {
		fmt.Fprintln(opts.Stderr, "fure: WARNING — install opened an io_uring; file ops through the ring were invisible to the tracer. Manifest may be incomplete.")
	}
	if res.TrackingIncomplete {
		fmt.Fprintln(opts.Stderr, "fure: WARNING — the install script exited while child processes were still running; fure stopped tracing them there. Files they change after that point are NOT in the manifest — treat the file list as a lower bound.")
	}
	if len(res.EvadedChecks) > 0 {
		fmt.Fprintf(opts.Stderr, "fure: WARNING — install probed %d tracer-detection path(s): %s\n",
			len(res.EvadedChecks), strings.Join(res.EvadedChecks, ", "))
	}
	if len(res.SideEffects) > 0 {
		var parts []string
		for b, n := range res.SideEffects {
			parts = append(parts, fmt.Sprintf("%s×%d", b, n))
		}
		fmt.Fprintf(opts.Stdout, "fure: install also invoked: %s — uninstall won't reverse these\n", strings.Join(parts, ", "))
	}
	if len(newListeners) > 0 {
		var parts []string
		for _, l := range newListeners {
			if l.Proto == "unix" {
				parts = append(parts, fmt.Sprintf("unix:%s", l.Addr))
			} else {
				parts = append(parts, fmt.Sprintf("%s://%s:%d", l.Proto, l.Addr, l.Port))
			}
		}
		fmt.Fprintf(opts.Stdout, "fure: new listener(s): %s\n", strings.Join(parts, ", "))
	}
	if len(newModules) > 0 {
		fmt.Fprintf(opts.Stdout, "fure: kernel module(s) loaded: %s\n", strings.Join(newModules, ", "))
	}
	if len(newUsers) > 0 {
		fmt.Fprintf(opts.Stdout, "fure: new user(s): %s\n", strings.Join(newUsers, ", "))
	}
	if len(newGroups) > 0 {
		fmt.Fprintf(opts.Stdout, "fure: new group(s): %s\n", strings.Join(newGroups, ", "))
	}
	if len(daemons) > 0 {
		fmt.Fprintf(opts.Stdout, "fure: %d spawned process(es) recorded (fure does not kill them):\n", len(daemons))
		for _, d := range daemons {
			state := "liveness unknown"
			if d.StartTime != 0 {
				if d.Alive() {
					state = "still running"
				} else {
					state = "exited"
				}
			}
			fmt.Fprintf(opts.Stdout, "  pid=%d [%s] %s\n", d.PID, state, abbrevN(d.Cmdline, 120))
		}
	}
	if len(fileCaps) > 0 {
		fmt.Fprintf(opts.Stdout, "fure: %d file(s) carry Linux capabilities (setcap):\n", len(fileCaps))
		for p, v := range fileCaps {
			fmt.Fprintf(opts.Stdout, "  %s  security.capability=%s\n", p, v)
		}
	}
	if n := len(res.OutboundConnects); n > 0 {
		fmt.Fprintf(opts.Stdout, "fure: install dialed %d unique destination(s); see `fure show %s` for the list\n", n, opts.Name)
	}

	// Detect files that another package manager already owns. For a
	// script like `curl ... | bash` that runs `apt install libfoo`
	// under the hood, every file apt dropped would otherwise be
	// classified as "fure-owned" and deleted on uninstall — breaking
	// anything else that depends on libfoo. We batch the lookup and
	// stamp ExternalOwner on the manifest entry.
	annotateExternalOwners(m)

	// Compute line-level diffs for Modified text files. Having these
	// lets uninstall remove exactly what the install added instead of
	// clobbering user edits made since. Falls back silently when a
	// file is binary or the pre-image isn't available.
	annotateAddedLines(m, backupDir)

	if err := m.Write(); err != nil {
		rbErr := rollbackReinstall(false)
		if rbErr != nil {
			return fmt.Errorf("write manifest: %v (rollback failed: %v)", err, rbErr)
		}
		if oldExists {
			return fmt.Errorf("write manifest: %w (previous installation restored)", err)
		}
		return fmt.Errorf("write manifest: %w", err)
	}

	manifestWritten = true

	if err := manifest.WithIndexLock(func(idx *manifest.Index) error {
		idx.Upsert(m)
		return nil
	}); err != nil {
		rbErr := rollbackReinstall(true)
		if rbErr != nil {
			return fmt.Errorf("update index: %v (rollback failed: %v)", err, rbErr)
		}
		if oldExists {
			return fmt.Errorf("update index: %w (previous installation restored)", err)
		}
		return err
	}

	action := "install"
	if m.Interrupted {
		action = "install_interrupted"
	} else if m.InstallFailed {
		action = "install_failed"
	}
	_ = manifest.AppendJournal(manifest.JournalEntry{
		Time: m.InstalledAt, Action: action, Package: m.Name,
		Source: m.Source, Script: m.ScriptSHA256, Files: len(m.Files),
	})

	// A failed or interrupted replacement is rolled back to the previous
	// working install. The failed new manifest was written above so the
	// new side effects could be reversed through the normal uninstaller.
	if res.ExitErr != nil && reinstall != nil {
		rbErr := rollbackReinstall(true)
		if rbErr != nil {
			return fmt.Errorf("install %q: %v (rollback failed: %v; previous snapshot at %s)", opts.Name, res.ExitErr, rbErr, reinstall.dir)
		}
		return fmt.Errorf("install %q: %w (previous installation restored)", opts.Name, res.ExitErr)
	}
	if reinstall != nil {
		reinstall.cleanup()
		reinstall = nil
	}

	status := "installed"
	if m.Interrupted {
		status = "interrupted (partial manifest written)"
	} else if m.InstallFailed {
		status = "installed (with errors — install script exited non-zero)"
	}
	if opts.JSON {
		writeInstallJSON(opts.Stdout, m, scriptHash)
	} else {
		fmt.Fprintf(opts.Stdout, "fure: %s %q — %d tracked files\n", status, opts.Name, len(m.Files))
		if m.Interrupted {
			fmt.Fprintln(opts.Stdout, "install was interrupted: the manifest records every observed change so you can uninstall the partial install")
		}
		if m.TrackingIncomplete {
			fmt.Fprintln(opts.Stdout, "tracking was incomplete: the manifest is a lower bound because child processes were still running when the script exited")
		}
		if m.InstallFailed {
			fmt.Fprintln(opts.Stdout, "the manifest records what was observed so you can still uninstall; re-run with --force after fixing the cause")
		}
	}
	// Scripting signal: when the install script exited non-zero
	// (bad hash, timeout, killed by the tracee, …), propagate as a
	// Go error so main returns exit code 1. The manifest still
	// landed on disk — the user can `fure uninstall` to clean up.
	// Previously we returned nil here and the user's CI saw a 0
	// exit despite "install script exited non-zero" on stderr.
	if res.ExitErr != nil {
		return fmt.Errorf("install %q: %w", opts.Name, res.ExitErr)
	}
	return nil
}

// writeInstallJSON emits a one-shot JSON record describing the install.
// Scripts consume this instead of parsing human lines. Shape is stable;
// new fields may be added at the end.
func writeInstallJSON(w io.Writer, m *manifest.Manifest, scriptHash string) {
	record := struct {
		Event              string    `json:"event"`
		Name               string    `json:"name"`
		Source             string    `json:"source,omitempty"`
		InstalledAt        time.Time `json:"installed_at"`
		ScriptSHA256       string    `json:"script_sha256,omitempty"`
		Files              int       `json:"files"`
		InstallFailed      bool      `json:"install_failed"`
		Interrupted        bool      `json:"interrupted"`
		TrackingIncomplete bool      `json:"tracking_incomplete"`
	}{
		Event:              "install",
		Name:               m.Name,
		Source:             m.Source,
		InstalledAt:        m.InstalledAt,
		ScriptSHA256:       scriptHash,
		Files:              len(m.Files),
		InstallFailed:      m.InstallFailed,
		Interrupted:        m.Interrupted,
		TrackingIncomplete: m.TrackingIncomplete,
	}
	b, _ := json.Marshal(record)
	fmt.Fprintln(w, string(b))
}

// fetchTimeout bounds total time for the HTTP fetch. Covers DNS, connect,
// TLS handshake, and the full body read — a server that opens the
// connection then stalls can't hang fure indefinitely.
const fetchTimeout = 60 * time.Second

// fetch downloads url to dst with three guarantees against the
// "mid-stream drop" class of failure that lets bash execute a
// truncated script:
//
//  1. We download to <dst>.partial first and only rename on full
//     success. A dropped connection leaves the partial file behind
//     (useful for debugging) but never a live install.sh.
//  2. If the server sent a Content-Length, we require the body to
//     match it. A truncated chunked transfer with no Content-Length
//     still ends with resp.Body returning EOF cleanly — but a short
//     read against a declared length is rejected.
//  3. We identify ourselves with a User-Agent so operators can see
//     where the traffic comes from. No personal info.
func fetch(url, dst string) error {
	ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "fure/"+fetchUA())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("http %s", resp.Status)
	}
	if resp.ContentLength > util.MaxScriptBytes {
		return fmt.Errorf("script too large: server declared %d bytes (max %d)", resp.ContentLength, util.MaxScriptBytes)
	}
	f, tmp, err := util.CreateTempSibling(dst, 0o755)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	n, err := io.Copy(f, io.LimitReader(resp.Body, util.MaxScriptBytes+1))
	closeErr := f.Close()
	if err != nil {
		return fmt.Errorf("read body: %w", err)
	}
	if closeErr != nil {
		return fmt.Errorf("close tmp: %w", closeErr)
	}
	if n > util.MaxScriptBytes {
		return fmt.Errorf("script too large (max %d bytes)", util.MaxScriptBytes)
	}
	// Content-Length check: if the server declared a size, enforce it.
	// resp.ContentLength is -1 when unknown (chunked encoding) — we don't
	// treat that as an error (common and legitimate), but we do refuse an
	// empty body.
	if resp.ContentLength >= 0 && n != resp.ContentLength {
		return fmt.Errorf("short read: got %d bytes, server declared %d", n, resp.ContentLength)
	}
	if n == 0 {
		return fmt.Errorf("empty body from %s", url)
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// fetchUA returns a short version string for the User-Agent header. Falls
// back to "dev" when the CLI didn't set one.
var fetchUAValue = "dev"

func fetchUA() string { return fetchUAValue }

// SetUserAgent lets cmd/fure thread the build-time version in so network
// traffic is identifiable as fure/<version>.
func SetUserAgent(v string) {
	if v != "" {
		fetchUAValue = v
	}
}

func copyFileLocal(src, dst string) error {
	// O_NONBLOCK keeps a FIFO at src from hanging before Stat can reject
	// it as non-regular. Cap the copy so a huge local script cannot fill
	// the store (fetched scripts use the same 64 MiB ceiling).
	in, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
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
	if st.Size() > util.MaxScriptBytes {
		return fmt.Errorf("%s: file too large (max %d bytes)", src, util.MaxScriptBytes)
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(out, io.LimitReader(in, util.MaxScriptBytes+1))
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if n > util.MaxScriptBytes {
		return fmt.Errorf("%s: file too large (max %d bytes)", src, util.MaxScriptBytes)
	}
	return nil
}

func review(scriptPath string, w io.Writer) error {
	pager := os.Getenv("PAGER")
	if pager == "" {
		pager = "less"
	}
	if _, err := exec.LookPath(pager); err != nil {
		b, err := readRegularFileLimited(scriptPath, util.MaxScriptBytes)
		if err != nil {
			return err
		}
		w.Write(b)
		return nil
	}
	cmd := exec.Command(pager, scriptPath)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	return cmd.Run()
}

// verifyGPG runs `gpg --verify` with an optional keyring override.
// Streams gpg's stderr to the user's stdout so trust failures are visible.
// Returns an error with a one-liner if gpg isn't installed or the
// signature doesn't verify.
func verifyGPG(scriptPath, sigPath, keyring string, out io.Writer) error {
	if _, err := exec.LookPath("gpg"); err != nil {
		return fmt.Errorf("gpg not installed; install gnupg to use --sig")
	}
	args := []string{"--batch", "--status-fd", "1"}
	if keyring != "" {
		// --no-default-keyring + --keyring <file> isolates verification to
		// the project keyring. Prevents a "trusted on the user's ring" key
		// from accidentally validating an attacker's signature.
		args = append(args, "--no-default-keyring", "--keyring", keyring)
	}
	args = append(args, "--verify", sigPath, scriptPath)
	cmd := exec.Command("gpg", args...)
	var status, stderr bytes.Buffer
	cmd.Stdout = &status
	cmd.Stderr = &stderr
	err := cmd.Run()
	// Always surface gpg's human-readable diagnostics — "Good signature
	// from ..." is trust-relevant information the user should see even
	// on success. Machine status is kept separate so untrusted text on
	// stderr can never spoof a [GNUPG:] VALIDSIG line.
	fmt.Fprintln(out, strings.TrimRight(stderr.String(), "\n"))
	if err != nil {
		return fmt.Errorf("signature did not verify")
	}
	// Belt-and-braces: look for the machine-readable VALIDSIG status
	// before accepting. Parse only the dedicated --status-fd stream.
	if !hasValidSigStatus(status.String()) {
		return fmt.Errorf("no VALIDSIG status from gpg")
	}
	return nil
}

// hasValidSigStatus reports whether the gpg status stream contains a
// VALIDSIG status line emitted for a real signature match.
func hasValidSigStatus(status string) bool {
	for _, line := range strings.Split(status, "\n") {
		if strings.HasPrefix(line, "[GNUPG:] VALIDSIG ") {
			return true
		}
	}
	return false
}

// uploadAndWait posts the install script to VT, polls until the analysis
// finishes (capped at 3 min), and returns the result. Caller still
// decides whether to block.
func uploadAndWait(parent context.Context, apiKey, path string, out io.Writer) *vt.Result {
	fmt.Fprintln(out, "fure: VT hash unknown — uploading for fresh analysis…")
	upCtx, upCancel := context.WithTimeout(parent, 90*time.Second)
	id, err := vt.UploadFile(upCtx, apiKey, path)
	upCancel()
	if err != nil {
		fmt.Fprintf(out, "fure: VT upload failed: %v\n", err)
		return &vt.Result{Verdict: vt.VerdictUnavailable, Reason: err.Error()}
	}
	fmt.Fprintf(out, "fure: uploaded, waiting on engines (up to 3m)…\n")
	waitCtx, waitCancel := context.WithTimeout(parent, 3*time.Minute)
	defer waitCancel()
	res, err := vt.WaitAnalysis(waitCtx, apiKey, id)
	if err != nil {
		fmt.Fprintf(out, "fure: VT analysis poll failed: %v\n", err)
		return &vt.Result{Verdict: vt.VerdictUnavailable, Reason: err.Error()}
	}
	return res
}

// sudoRE matches an invocation of a privilege-escalation tool at a word
// boundary. It will fire on genuine calls (`sudo foo`) and on false
// positives (strings, comments) — the latter is fine, the user can edit
// the script if fure misreads it.
var sudoRE = regexp.MustCompile(`\b(sudo|doas|pkexec)\b`)

// scriptUsesSudo reads scriptPath and returns (true, "sudo"|"doas"|"pkexec")
// if any of those tokens appear outside a leading-#-comment line. Returns
// false on any read error — fure will just proceed without the sudo gate.
func scriptUsesSudo(scriptPath string) (bool, string) {
	// Staged scripts are capped at MaxScriptBytes; read with the same
	// bounded, no-follow helper so a swapped special file cannot hang.
	b, err := readRegularFileLimited(scriptPath, util.MaxScriptBytes)
	if err != nil {
		return false, ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		trim := strings.TrimLeft(line, " \t")
		if strings.HasPrefix(trim, "#") {
			continue
		}
		if m := sudoRE.FindString(trim); m != "" {
			return true, m
		}
	}
	return false, ""
}

// replaceEnv sets key=value in env, replacing any existing entry.
func replaceEnv(env []string, key, value string) []string {
	prefix := key + "="
	out := env[:0:len(env)]
	for _, e := range env {
		if !strings.HasPrefix(e, prefix) {
			out = append(out, e)
		}
	}
	return append(out, prefix+value)
}

func confirm(r io.Reader, w io.Writer, prompt string) bool {
	if r == nil {
		r = os.Stdin
	}
	fmt.Fprintf(w, "%s [y/N]: ", prompt)
	buf := make([]byte, 8)
	n, err := r.Read(buf)
	if err != nil || n == 0 {
		return false
	}
	c := buf[0]
	return c == 'y' || c == 'Y'
}

// abbrevN trims s to at most n bytes, adding an ellipsis when truncated.
func abbrevN(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

// annotateExternalOwners stamps m.Files[].ExternalOwner for files that
// belong to another package manager. We only ask for paths that look
// like system paths — asking dpkg about /home/user/.bashrc wastes time.
func annotateExternalOwners(m *manifest.Manifest) {
	var toCheck []string
	for _, f := range m.Files {
		if f.IsDir || f.Op != manifest.Created {
			continue
		}
		if pkgowner.LooksSystemOwned(f.Path) {
			toCheck = append(toCheck, f.Path)
		}
	}
	if len(toCheck) == 0 {
		return
	}
	owners := pkgowner.Query(toCheck)
	for i := range m.Files {
		if o, ok := owners[m.Files[i].Path]; ok {
			m.Files[i].ExternalOwner = o
		}
	}
}

// annotateAddedLines computes a line-level diff for every Modified text
// file whose pre-image is available in backupDir. Stores m.Files[i].AddedLines
// so uninstall can remove exactly those lines from the then-current content.
func annotateAddedLines(m *manifest.Manifest, backupDir string) {
	for i := range m.Files {
		f := &m.Files[i]
		if f.Op != manifest.Modified || f.Backup == "" || f.BackupUnreliable {
			continue
		}
		backupPath := filepath.Join(backupDir, f.Backup)
		pre, err := readRegularFileLimited(backupPath, maxAddedLinesFileBytes)
		if err != nil {
			continue
		}
		post, err := readRegularFileLimited(f.Path, maxAddedLinesFileBytes)
		if err != nil {
			continue
		}
		if !isText(pre) || !isText(post) {
			continue
		}
		added := appendedLines(string(pre), string(post))
		if added != nil {
			f.AddedLines = added
		}
	}
}

const maxAddedLinesFileBytes int64 = 16 << 20

// readRegularFileLimited reads a regular file without following a final
// symlink and refuses FIFOs/devices and oversized files, so a hostile or
// accidental special file at a tracked path cannot hang or OOM fure.
func readRegularFileLimited(path string, limit int64) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	if st.Size() > limit {
		return nil, fmt.Errorf("%s: file too large", path)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st2, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st2.Mode().IsRegular() || st2.Size() > limit {
		return nil, fmt.Errorf("%s: not a bounded regular file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s: file too large", path)
	}
	return b, nil
}

// appendedLines returns the suffix of `post` beyond `pre` when post is
// exactly pre + some number of extra lines. Returns nil for any other
// kind of edit (mid-file insertion, line deletion, rewrite) — we don't
// try to be clever there; the whole-file restore path handles those.
func appendedLines(pre, post string) []string {
	if !strings.HasPrefix(post, pre) {
		return nil
	}
	suffix := post[len(pre):]
	if suffix == "" {
		return nil
	}
	// Normalize: drop trailing empty from split, keep one leading \n
	// if pre didn't end with one (so the new content is distinct lines).
	lines := strings.Split(suffix, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return nil
	}
	return lines
}

// isText is a quick heuristic: UTF-8ish and no NUL bytes in the first 8KiB.
func isText(b []byte) bool {
	n := len(b)
	if n > 8192 {
		n = 8192
	}
	for _, c := range b[:n] {
		if c == 0 {
			return false
		}
	}
	return true
}
