// Package cli routes subcommands.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/l1c7/fure/internal/discover"
	"github.com/l1c7/fure/internal/installer"
	"github.com/l1c7/fure/internal/lockfile"
	"github.com/l1c7/fure/internal/manifest"
	"github.com/l1c7/fure/internal/paths"
	"github.com/l1c7/fure/internal/sandbox"
	"github.com/l1c7/fure/internal/uninstaller"
	"github.com/l1c7/fure/internal/util"
)

const usage = `fure — tracked curl|bash installer

Usage:
  fure version                     print the version and exit
  fure install <name> <url>        fetch + run under tracking
  fure install <name> --from FILE  run a local script instead
  fure list                        installed packages
  fure show <name>                 detailed info for one package
  fure files <name>                files owned by a package
  fure which <path>                which package owns this path?
  fure verify <name>               hash-check against the manifest
  fure diff <name>                 show drift and missing files
  fure history [<name>]            chronological log of installs/uninstalls
  fure upgrade <name>              re-fetch the source URL and reinstall if changed
      --yes                          don't prompt when source has changed
  fure uninstall <name>            remove CREATED files
      --restore-modified             also revert MODIFIED / resurrect DELETED
      --force                        proceed even if drift is detected
      --dry-run                      print the plan without touching anything
      --no-service-cleanup           skip systemctl stop/disable + udev/cron reloads
  fure drift <name>                report files changed/added since install
      --roots PATHS                  colon-separated extra dirs to scan
      --all                          scan every installed package
  fure discover                    find curl|bash installs that pre-date fure
      --all                          also list ones fure already manages
  fure adopt <name>                bring a discovered install into fure's ledger
      --yes                          don't prompt
  fure dryrun <name> <url>         run install in a bwrap sandbox; nothing persists
      --from FILE                    use a local script instead of a URL
  fure sandbox install <name> <url|--from FILE>
                                   install into a persistent overlay sandbox
      --entry PATH                   where 'fure sandbox run' should exec from
      --net none|share               default net policy (default: none)
      --shell SHELL                  interpreter (default: bash)
      --timeout DUR                  kill the install after DUR
  fure sandbox run <name> [args...]  exec the installed entry point in the sandbox
      --entry PATH                   override the recorded entry
      --net none|share               override the recorded net policy
  fure sandbox list                  list every installed sandbox
  fure sandbox uninstall <name>      drop the sandbox overlay
  fure clean                       prune pre-image backups older than --older-than
      --older-than DUR               e.g. 720h (30d); default: report only
      --yes                          delete without confirming
  fure gc                          remove orphaned package dirs with no index entry
      --yes                          delete without confirming
  fure lock [<name> ...] [--all]   write a pinned fure.lock entry for each name
      --out FILE                     lockfile path (default fure.lock)

Scripting:
  --json                           every read-only command plus install/uninstall
                                     accepts --json for stable machine-readable output

Common flags for install:
  --from FILE     use a local script instead of a URL
  --review        page the script before running
  --yes           skip the confirmation prompt
  --force         reinstall over an existing package
  --no-vt         skip VirusTotal check even if FURE_VT_API_KEY is set
  --vt-upload     if VT hasn't seen the script, upload for fresh analysis
                    (adds 30–120s; sends your script to VT — public install
                    scripts only. Can also be set via FURE_VT_UPLOAD=1.)
  --expected-sha256 HASH  refuse install unless the fetched script matches
  --sig URL       detached GPG signature URL; verified before anything runs
  --sig-file PATH same, from a local file
  --keyring PATH  GPG keyring to verify --sig against (default: user's ring)
  --lock FILE     fure.lock pinning script hashes; refuses install on mismatch
  --json          one-line JSON summary on completion
  --shell SHELL   interpreter (default: bash)
  --timeout DUR   kill the install if it exceeds DUR (e.g. 10m); 0 = unlimited

Environment:
  FURE_HOME              override data dir (default: $XDG_DATA_HOME/fure)
  FURE_VT_API_KEY        VirusTotal API key for script lookup
  FURE_VT_UPLOAD=1       enable --vt-upload by default
  FURE_USE_STRACE=1      use the strace fallback tracer
  FURE_ALLOW_PREFIXES    colon-separated prefixes to allow despite blacklist
  FURE_MAX_BACKUP_MB     pre-image backup cap in MiB (default 1024; 0 = unlimited)
`

// version is populated at startup by SetVersion; defaults to "dev".
var version = "dev"

// SetVersion lets cmd/fure/main.go thread the build-time version in.
func SetVersion(v string) {
	if v != "" {
		version = v
	}
}

func Run(args []string) error {
	if len(args) == 0 {
		fmt.Print(usage)
		return nil
	}
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Print(usage)
		return nil
	case "version", "--version", "-version":
		fmt.Println("fure", version)
		return nil
	case "install":
		return cmdInstall(args[1:])
	case "list":
		return cmdList(args[1:])
	case "files":
		return cmdFiles(args[1:])
	case "verify":
		return cmdVerify(args[1:])
	case "diff":
		return cmdDiff(args[1:])
	case "uninstall":
		return cmdUninstall(args[1:])
	case "which":
		return cmdWhich(args[1:])
	case "show":
		return cmdShow(args[1:])
	case "history":
		return cmdHistory(args[1:])
	case "upgrade":
		return cmdUpgrade(args[1:])
	case "clean":
		return cmdClean(args[1:])
	case "gc":
		return cmdGC(args[1:])
	case "drift":
		return cmdDrift(args[1:])
	case "dryrun":
		return cmdDryRun(args[1:])
	case "lock":
		return cmdLock(args[1:])
	case "sandbox":
		return cmdSandbox(args[1:])
	case "discover":
		return cmdDiscover(args[1:])
	case "adopt":
		return cmdAdopt(args[1:])
	default:
		return fmt.Errorf("unknown command %q (try `fure help`)", args[0])
	}
}

// cmdDiscover walks the registry of known curl|bash installers and
// reports which ones exist on this system that fure didn't install.
// With --all it also shows installers fure already manages.
func cmdDiscover(args []string) error {
	fs := flag.NewFlagSet("discover", flag.ContinueOnError)
	all := fs.Bool("all", false, "include installers fure already manages")
	emitJSON := fs.Bool("json", false, "one JSON row per discovery")
	if err := fs.Parse(args); err != nil {
		return err
	}
	home := paths.EffectiveHome()
	ds := discover.Scan(home)
	if !*all {
		filtered := ds[:0]
		for _, d := range ds {
			if !d.InFure {
				filtered = append(filtered, d)
			}
		}
		ds = filtered
	}
	if *emitJSON {
		type row struct {
			Name        string    `json:"name"`
			Homepage    string    `json:"homepage,omitempty"`
			Roots       []string  `json:"roots"`
			Executable  string    `json:"executable,omitempty"`
			SizeBytes   int64     `json:"size_bytes"`
			Mtime       time.Time `json:"mtime,omitempty"`
			Files       int       `json:"files"`
			DotfileMods []string  `json:"dotfile_mods,omitempty"`
			InFure      bool      `json:"in_fure"`
			Adoptable   bool      `json:"adoptable"`
		}
		rows := make([]row, 0, len(ds))
		for _, d := range ds {
			var mods []string
			for _, m := range d.DotfileMods {
				mods = append(mods, m.Path)
			}
			rows = append(rows, row{
				Name: d.Entry.Name, Homepage: d.Entry.Homepage,
				Roots: d.FoundRoots, Executable: d.ExecutableAt,
				SizeBytes: d.SizeBytes, Mtime: d.Mtime,
				Files:       len(d.Files),
				DotfileMods: mods,
				InFure:      d.InFure,
				Adoptable:   !d.InFure,
			})
		}
		return writeJSON(rows)
	}
	if len(ds) == 0 {
		fmt.Println("(no untracked curl|bash installs found)")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tSTATUS\tFILES\tSIZE\tAGE\tROOTS\tDOTFILES")
	for _, d := range ds {
		status := "adoptable"
		if d.InFure {
			status = "managed"
		}
		roots := strings.Join(d.FoundRoots, ",")
		if roots == "" && d.ExecutableAt != "" {
			roots = d.ExecutableAt
		}
		var dfs []string
		for _, m := range d.DotfileMods {
			dfs = append(dfs, filepath.Base(m.Path))
		}
		age := "-"
		if !d.Mtime.IsZero() {
			age = time.Since(d.Mtime).Round(time.Hour).String()
		}
		fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\t%s\t%s\n",
			d.Entry.Name, status, len(d.Files),
			humanBytes(d.SizeBytes), age,
			roots, strings.Join(dfs, ","))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Println()
	fmt.Println("to bring one under fure's ledger: fure adopt <name>")
	fmt.Println("then: fure files <name> / fure uninstall <name> --restore-modified")
	return nil
}

// cmdAdopt builds a synthetic manifest for a discovered install so
// the normal uninstall/verify/files commands work on it. Not a
// retroactive pre-image capture — we can't re-create what was in
// the user's .bashrc before bun appended its PATH stanza — but good
// enough that `fure uninstall --restore-modified` will remove the
// files AND strip the known marker block from the dotfiles.
func cmdAdopt(args []string) error {
	positionals, flags := splitPositionalFlags(args, nil)
	fs := flag.NewFlagSet("adopt", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "skip confirmation prompt")
	if err := fs.Parse(flags); err != nil {
		return err
	}
	if len(positionals) == 0 {
		return errors.New("adopt: missing <name> (try `fure discover`)")
	}
	name := positionals[0]
	if err := paths.ValidName(name); err != nil {
		return fmt.Errorf("adopt: %w", err)
	}
	home := paths.EffectiveHome()

	// Re-run scan so we don't trust a stale discovery and so we report
	// exactly what will be adopted.
	var found *discover.Discovery
	for _, d := range discover.Scan(home) {
		if d.Entry.Name == name {
			d := d
			found = &d
			break
		}
	}
	if found == nil {
		return fmt.Errorf("adopt: %q not found by discover", name)
	}
	if found.InFure {
		return fmt.Errorf("adopt: %q is already managed by fure", name)
	}

	// Summary before committing.
	fmt.Printf("fure: adopting %q (%d files, %s, %d dotfile(s) with markers)\n",
		name, len(found.Files), humanBytes(found.SizeBytes), len(found.DotfileMods))
	for _, r := range found.FoundRoots {
		fmt.Printf("  root: %s\n", r)
	}
	if found.ExecutableAt != "" {
		fmt.Printf("  exec: %s\n", found.ExecutableAt)
	}
	for _, df := range found.DotfileMods {
		fmt.Printf("  %s: +%d line(s) will be reverted on uninstall\n",
			df.Path, len(df.AddedLines))
	}
	if !*yes {
		fmt.Print("proceed? [y/N] ")
		var ans string
		fmt.Scanln(&ans)
		if !strings.EqualFold(strings.TrimSpace(ans), "y") {
			return errors.New("aborted")
		}
	}

	if err := paths.EnsureLayout(); err != nil {
		return err
	}
	m := found.BuildManifest()
	if err := m.Write(); err != nil {
		return err
	}
	if err := manifest.WithIndexLock(func(idx *manifest.Index) error {
		idx.Upsert(m)
		return nil
	}); err != nil {
		return err
	}
	_ = manifest.AppendJournal(manifest.JournalEntry{
		Time: time.Now().UTC(), Action: "install", Package: name,
		Source: found.Entry.Homepage, Files: len(m.Files),
		Note: "adopted (pre-fure install)",
	})
	fmt.Printf("fure: adopted %q — %d entries recorded\n", name, len(m.Files))
	fmt.Printf("to remove:  fure uninstall %s --restore-modified\n", name)
	return nil
}

// cmdSandbox dispatches sandbox subcommands: install, run, list, uninstall.
func cmdSandbox(args []string) error {
	if len(args) == 0 {
		return errors.New("sandbox: missing subcommand (install|run|list|uninstall)")
	}
	switch args[0] {
	case "install":
		return cmdSandboxInstall(args[1:])
	case "run":
		return cmdSandboxRun(args[1:])
	case "list":
		return cmdSandboxList(args[1:])
	case "uninstall":
		return cmdSandboxUninstall(args[1:])
	default:
		return fmt.Errorf("sandbox: unknown subcommand %q", args[0])
	}
}

func cmdSandboxInstall(args []string) error {
	positionals, flags := splitPositionalFlags(args, map[string]bool{
		"--from": true, "-from": true,
		"--entry": true, "-entry": true,
		"--net": true, "-net": true,
		"--shell": true, "-shell": true,
		"--timeout": true, "-timeout": true,
	})
	fs := flag.NewFlagSet("sandbox install", flag.ContinueOnError)
	from := fs.String("from", "", "local install script (instead of URL)")
	entry := fs.String("entry", "", "path to the binary `fure sandbox run` should exec")
	net := fs.String("net", "none", "network policy: none (isolated) | share (host netns)")
	shell := fs.String("shell", "bash", "interpreter")
	timeout := fs.Duration("timeout", 10*time.Minute, "kill the install after this")
	if err := fs.Parse(flags); err != nil {
		return err
	}
	if len(positionals) == 0 {
		return errors.New("sandbox install: missing <name>")
	}
	name := positionals[0]
	if err := paths.ValidName(name); err != nil {
		return fmt.Errorf("sandbox install: %w", err)
	}
	url := ""
	if *from == "" {
		if len(positionals) < 2 {
			return errors.New("sandbox install: missing <url> (or pass --from FILE)")
		}
		url = positionals[1]
	}
	return sandbox.Install(sandbox.InstallOpts{
		Name:    name,
		URL:     url,
		File:    *from,
		Entry:   *entry,
		Net:     *net,
		Shell:   *shell,
		Timeout: *timeout,
		Stdout:  os.Stdout,
		Stderr:  os.Stderr,
		Stdin:   os.Stdin,
	})
}

func cmdSandboxRun(args []string) error {
	// sandbox run's args have two populations: fure's own
	// (--entry, --net), and the sandboxed program's. A `--` separator
	// ends fure's parsing and everything after flows through verbatim.
	// Without `--` we stop at the first positional and treat the rest
	// as pass-through — so `sandbox run uv --version` passes --version
	// to uv rather than confusing fure's flag.FlagSet.
	var entry, net, name string
	var passThrough []string
	i := 0
	for i < len(args) {
		a := args[i]
		switch {
		case a == "--":
			passThrough = args[i+1:]
			i = len(args)
		case a == "--entry" || a == "-entry":
			if i+1 >= len(args) {
				return errors.New("sandbox run: --entry needs a value")
			}
			entry = args[i+1]
			i += 2
		case strings.HasPrefix(a, "--entry=") || strings.HasPrefix(a, "-entry="):
			_, v, _ := strings.Cut(a, "=")
			entry = v
			i++
		case a == "--net" || a == "-net":
			if i+1 >= len(args) {
				return errors.New("sandbox run: --net needs a value")
			}
			net = args[i+1]
			i += 2
		case strings.HasPrefix(a, "--net=") || strings.HasPrefix(a, "-net="):
			_, v, _ := strings.Cut(a, "=")
			net = v
			i++
		default:
			if name == "" {
				name = a
				i++
			} else {
				passThrough = args[i:]
				i = len(args)
			}
		}
	}
	if name == "" {
		return errors.New("sandbox run: missing <name>")
	}
	if err := paths.ValidName(name); err != nil {
		return fmt.Errorf("sandbox run: %w", err)
	}
	return sandbox.Run(sandbox.RunOpts{
		Name:   name,
		Entry:  entry,
		Net:    net,
		Args:   passThrough,
		Stdin:  os.Stdin,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
	})
}

func cmdSandboxList(args []string) error {
	asJSON, _ := extractJSONFlag(args)
	names, err := sandbox.List()
	if err != nil {
		return err
	}
	type row struct {
		Name        string    `json:"name"`
		Source      string    `json:"source,omitempty"`
		InstalledAt time.Time `json:"installed_at"`
		Entry       string    `json:"entry,omitempty"`
		RC          int       `json:"install_rc"`
		Net         string    `json:"net_default"`
	}
	var rows []row
	for _, n := range names {
		md, err := sandbox.Load(n)
		if err != nil {
			continue
		}
		rows = append(rows, row{
			Name: md.Name, Source: md.Source,
			InstalledAt: md.InstalledAt,
			Entry:       md.Entry,
			RC:          md.InstallRC,
			Net:         md.NetDefault,
		})
	}
	if asJSON {
		if rows == nil {
			rows = []row{}
		}
		return writeJSON(rows)
	}
	if len(rows) == 0 {
		fmt.Println("(no sandboxes)")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tRC\tNET\tENTRY\tSOURCE")
	for _, r := range rows {
		src := r.Source
		if src == "" {
			src = "(local)"
		}
		entry := r.Entry
		if entry == "" {
			entry = "-"
		}
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\n", r.Name, r.RC, r.Net, entry, src)
	}
	return w.Flush()
}

func cmdSandboxUninstall(args []string) error {
	if len(args) == 0 {
		return errors.New("sandbox uninstall: missing <name>")
	}
	name := args[0]
	if err := paths.ValidName(name); err != nil {
		return fmt.Errorf("sandbox uninstall: %w", err)
	}
	if err := sandbox.Uninstall(name); err != nil {
		return err
	}
	fmt.Printf("sandbox: removed %q\n", name)
	return nil
}

func cmdInstall(args []string) error {
	positionals, flags := splitPositionalFlags(args, map[string]bool{
		"--from": true, "-from": true, "--shell": true, "-shell": true,
		"--timeout": true, "-timeout": true,
		"--expected-sha256": true, "-expected-sha256": true,
		"--sig": true, "-sig": true,
		"--sig-file": true, "-sig-file": true,
		"--keyring": true, "-keyring": true,
		"--lock": true, "-lock": true,
	})
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	from := fs.String("from", "", "local script path")
	review := fs.Bool("review", false, "page the script before running")
	yes := fs.Bool("yes", false, "skip confirmation")
	force := fs.Bool("force", false, "reinstall over an existing package")
	noVT := fs.Bool("no-vt", false, "skip VirusTotal check even if FURE_VT_API_KEY is set")
	vtUpload := fs.Bool("vt-upload", os.Getenv("FURE_VT_UPLOAD") == "1",
		"if VT hasn't seen the script, upload it for fresh analysis (slow, privacy-sensitive)")
	shell := fs.String("shell", "bash", "interpreter")
	timeout := fs.Duration("timeout", 0, "kill the install if it exceeds this (e.g. 10m, 2h); 0 = unlimited")
	expectedSHA := fs.String("expected-sha256", "", "refuse install unless the fetched script hashes to this sha256")
	sig := fs.String("sig", "", "URL of a detached GPG signature; verified before running")
	sigFile := fs.String("sig-file", "", "local path to a detached GPG signature; verified before running")
	keyring := fs.String("keyring", "", "GPG keyring to verify --sig against (defaults to the user's ring)")
	lock := fs.String("lock", "", "fure.lock file pinning script hashes; refuses install on mismatch")
	emitJSON := fs.Bool("json", false, "print a one-line JSON summary of the install instead of chatty output")
	if err := fs.Parse(flags); err != nil {
		return err
	}
	if len(positionals) == 0 {
		return errors.New("install: missing <name>")
	}
	name := positionals[0]
	if err := paths.ValidName(name); err != nil {
		return fmt.Errorf("install: %w", err)
	}
	url := ""
	if *from == "" {
		if len(positionals) < 2 {
			return errors.New("install: missing <url> (or pass --from FILE)")
		}
		url = positionals[1]
	}
	return installer.Install(installer.Options{
		Name:           name,
		URL:            url,
		File:           *from,
		Review:         *review,
		Yes:            *yes,
		Force:          *force,
		NoVT:           *noVT,
		VTUpload:       *vtUpload,
		Shell:          *shell,
		Timeout:        *timeout,
		ExpectedSHA256: *expectedSHA,
		SigURL:         *sig,
		SigFile:        *sigFile,
		Keyring:        *keyring,
		LockPath:       *lock,
		JSON:           *emitJSON,
		Stdout:         os.Stdout,
		Stderr:         os.Stderr,
		Stdin:          os.Stdin,
	})
}

func cmdList(args []string) error {
	asJSON, _ := extractJSONFlag(args)
	idx, err := manifest.LoadIndex()
	if err != nil {
		return err
	}
	entries := idx.ListSorted()
	if asJSON {
		if entries == nil {
			entries = []manifest.IndexEntry{}
		}
		return writeJSON(entries)
	}
	if len(entries) == 0 {
		fmt.Println("(no packages installed)")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tSTATUS\tFILES\tINSTALLED\tSOURCE")
	for _, e := range entries {
		src := e.Source
		if src == "" {
			src = "(local)"
		}
		status := "ok"
		if e.Interrupted {
			status = "interrupted"
		} else if e.InstallFailed {
			status = "failed"
		}
		if e.TrackingIncomplete {
			if status == "ok" {
				status = "incomplete"
			} else {
				status += "+incomplete"
			}
		}
		fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\n", e.Name, status, e.FileCount, e.InstalledAt.Local().Format(time.RFC3339), src)
	}
	return w.Flush()
}

func cmdFiles(args []string) error {
	asJSON, rest := extractJSONFlag(args)
	if len(rest) == 0 {
		return errors.New("files: missing <name>")
	}
	m, err := manifest.Load(rest[0])
	if err != nil {
		return err
	}
	if asJSON {
		return writeJSON(m.Files)
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "OP\tMODE\tPATH")
	for _, f := range m.Files {
		mode := f.Mode
		if mode == "" {
			mode = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", f.Op, mode, f.Path)
	}
	return w.Flush()
}

func cmdVerify(args []string) error {
	asJSON, rest := extractJSONFlag(args)
	if len(rest) == 0 {
		return errors.New("verify: missing <name>")
	}
	m, err := manifest.Load(rest[0])
	if err != nil {
		return err
	}
	var missing, drift []string
	for _, f := range m.Files {
		if f.IsDir {
			continue
		}
		var want string
		switch f.Op {
		case manifest.Created:
			want = f.SHA256
		case manifest.Modified:
			want = f.PostSHA256
		default:
			continue
		}
		if !util.Exists(f.Path) {
			missing = append(missing, f.Path)
			continue
		}
		cur, _ := util.SHA256File(f.Path)
		if want != "" && cur != want {
			drift = append(drift, f.Path)
		}
	}
	if asJSON {
		return writeJSON(map[string]any{
			"name":    rest[0],
			"total":   len(m.Files),
			"missing": nilSafe(missing),
			"drift":   nilSafe(drift),
			"ok":      len(missing) == 0 && len(drift) == 0,
		})
	}
	for _, p := range missing {
		fmt.Printf("missing: %s\n", p)
	}
	for _, p := range drift {
		fmt.Printf("drift:   %s\n", p)
	}
	if len(missing)+len(drift) == 0 {
		fmt.Printf("ok: %d files match\n", len(m.Files))
	} else {
		fmt.Printf("%d file(s) drifted or missing\n", len(missing)+len(drift))
	}
	return nil
}

func cmdDiff(args []string) error { return cmdVerify(args) }

// cmdWhich scans every installed manifest for the given path. A path may be
// owned by more than one package when installs share a file (completion
// script, binary shim, etc.); the output lists each owner on its own line.
func cmdWhich(args []string) error {
	asJSON, rest := extractJSONFlag(args)
	if len(rest) == 0 {
		return errors.New("which: missing <path>")
	}
	needle := rest[0]
	if !filepath.IsAbs(needle) {
		if abs, err := filepath.Abs(needle); err == nil {
			needle = abs
		}
	}
	needle = filepath.Clean(needle)
	// Also try the fully resolved form — the manifest might record the
	// symlink target (e.g. /home/user/.bun/bin/bun) even though the user
	// typed a path that passes through a symlink.
	needles := []string{needle}
	if resolved, err := filepath.EvalSymlinks(needle); err == nil && resolved != needle {
		needles = append(needles, resolved)
	}

	idx, err := manifest.LoadIndex()
	if err != nil {
		return err
	}
	var hits []struct {
		Pkg  string
		Op   manifest.FileOp
		Mode string
		Path string
	}
	match := func(p string) bool {
		for _, n := range needles {
			if p == n {
				return true
			}
		}
		return false
	}
	for name := range idx.Packages {
		m, err := manifest.Load(name)
		if err != nil {
			continue
		}
		for _, f := range m.Files {
			if match(f.Path) {
				hits = append(hits, struct {
					Pkg  string
					Op   manifest.FileOp
					Mode string
					Path string
				}{name, f.Op, f.Mode, f.Path})
			}
		}
	}
	if asJSON {
		if hits == nil {
			hits = []struct {
				Pkg  string
				Op   manifest.FileOp
				Mode string
				Path string
			}{}
		}
		return writeJSON(hits)
	}
	if len(hits) == 0 {
		fmt.Printf("no package owns %s\n", needle)
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "PACKAGE\tOP\tMODE\tPATH")
	for _, h := range hits {
		mode := h.Mode
		if mode == "" {
			mode = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", h.Pkg, h.Op, mode, h.Path)
	}
	return w.Flush()
}

// cmdShow prints a detailed summary for one package: source, timestamps,
// script sha256, file breakdown by op, total bytes, backup dir size.
func cmdShow(args []string) error {
	asJSON, rest := extractJSONFlag(args)
	if len(rest) == 0 {
		return errors.New("show: missing <name>")
	}
	m, err := manifest.Load(rest[0])
	if err != nil {
		return err
	}
	if asJSON {
		return writeJSON(m)
	}
	var created, modified, deleted, backups int
	var totalBytes int64
	for _, f := range m.Files {
		switch f.Op {
		case manifest.Created:
			created++
		case manifest.Modified:
			modified++
		case manifest.Deleted:
			deleted++
		}
		if f.Backup != "" {
			backups++
		}
		if st, err := os.Lstat(f.Path); err == nil && st.Mode().IsRegular() {
			totalBytes += st.Size()
		}
	}
	backupDir := manifest.BackupDir(m.Name)
	var backupBytes int64
	filepath.Walk(backupDir, func(_ string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			backupBytes += info.Size()
		}
		return nil
	})
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	if len(m.SideEffectCalls) > 0 {
		defer func() {
			fmt.Printf("\nside-effect invocations recorded:\n")
			for _, c := range m.SideEffectCalls {
				fmt.Printf("  %s\n", strings.Join(c.Argv, " "))
			}
		}()
	}
	if len(m.OutboundConnects) > 0 {
		defer func() {
			fmt.Printf("\noutbound connects:\n")
			for _, c := range m.OutboundConnects {
				tag := ""
				if c.DNS {
					tag = "  (DNS)"
				}
				if c.Family == "unix" {
					fmt.Printf("  unix:%s%s\n", c.Addr, tag)
				} else {
					fmt.Printf("  %s://%s:%d%s\n", c.Family, c.Addr, c.Port, tag)
				}
			}
		}()
	}
	if len(m.NewListeners) > 0 {
		defer func() {
			fmt.Printf("\nnew listeners:\n")
			for _, l := range m.NewListeners {
				if l.Proto == "unix" {
					fmt.Printf("  unix:%s\n", l.Addr)
				} else {
					fmt.Printf("  %s://%s:%d\n", l.Proto, l.Addr, l.Port)
				}
			}
		}()
	}
	if len(m.SpawnedDaemons) > 0 {
		defer func() {
			fmt.Printf("\nspawned processes recorded (fure does not kill them):\n")
			for _, d := range m.SpawnedDaemons {
				state := "liveness unknown (recorded before start-time tracking)"
				if d.StartTime != 0 {
					if d.Alive() {
						state = "still running"
					} else {
						state = "exited"
					}
				}
				fmt.Printf("  pid=%d [%s] %s\n", d.PID, state, d.Cmdline)
			}
		}()
	}
	if m.Interrupted {
		defer func() {
			fmt.Printf("\ninstall interrupted: the script was cancelled before it finished.\n")
			fmt.Printf("The manifest records the observed partial changes so `fure uninstall` can reverse them.\n")
		}()
	}
	if m.TrackingIncomplete {
		defer func() {
			fmt.Printf("\ntracking incomplete: the install script exited while child processes were still running.\n")
			fmt.Printf("Files they changed after that point are not in this manifest; treat the file list as a lower bound.\n")
		}()
	}
	fmt.Fprintf(w, "name\t%s\n", m.Name)
	src := m.Source
	if src == "" {
		src = "(local --from)"
	}
	fmt.Fprintf(w, "source\t%s\n", src)
	fmt.Fprintf(w, "installed\t%s\n", m.InstalledAt.Format(time.RFC3339))
	if m.ScriptSHA256 != "" {
		fmt.Fprintf(w, "script sha256\t%s\n", m.ScriptSHA256)
	}
	status := "ok"
	if m.Interrupted {
		status = "install_interrupted"
	} else if m.InstallFailed {
		status = "install_failed"
	}
	if m.TrackingIncomplete {
		if status == "ok" {
			status = "tracking_incomplete"
		} else {
			status += "+tracking_incomplete"
		}
	}
	fmt.Fprintf(w, "status\t%s\n", status)
	fmt.Fprintf(w, "files\t%d created / %d modified / %d deleted\n", created, modified, deleted)
	fmt.Fprintf(w, "live bytes\t%s\n", humanBytes(totalBytes))
	fmt.Fprintf(w, "backups\t%d entries, %s on disk\n", backups, humanBytes(backupBytes))
	return w.Flush()
}

func humanBytes(n int64) string {
	const k = 1024
	switch {
	case n < k:
		return fmt.Sprintf("%d B", n)
	case n < k*k:
		return fmt.Sprintf("%.1f KiB", float64(n)/k)
	case n < k*k*k:
		return fmt.Sprintf("%.1f MiB", float64(n)/(k*k))
	default:
		return fmt.Sprintf("%.1f GiB", float64(n)/(k*k*k))
	}
}

// cmdHistory prints the state-change journal, newest first. With a name
// argument it filters to entries about that package.
func cmdHistory(args []string) error {
	asJSON, rest := extractJSONFlag(args)
	var filter string
	if len(rest) > 0 {
		filter = rest[0]
	}
	j, err := manifest.LoadJournal()
	if err != nil {
		return err
	}
	if asJSON {
		if filter == "" {
			if j == nil {
				j = []manifest.JournalEntry{}
			}
			return writeJSON(j)
		}
		filtered := []manifest.JournalEntry{}
		for _, e := range j {
			if e.Package == filter {
				filtered = append(filtered, e)
			}
		}
		return writeJSON(filtered)
	}
	if len(j) == 0 {
		fmt.Println("no history yet")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "TIME\tACTION\tPACKAGE\tDETAIL")
	for i := len(j) - 1; i >= 0; i-- {
		e := j[i]
		if filter != "" && e.Package != filter {
			continue
		}
		detail := ""
		switch {
		case e.Action == "install" || e.Action == "install_failed":
			detail = fmt.Sprintf("%d files, source=%s", e.Files, abbrev(e.Source, 40))
		case e.Action == "upgrade":
			detail = e.Note
		case e.Action == "uninstall":
			detail = fmt.Sprintf("%d files removed", e.Files)
		case e.Action == "clean":
			detail = e.Note
		case e.Action == "gc":
			detail = e.Note
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n",
			e.Time.Format(time.RFC3339), e.Action, e.Package, detail)
	}
	return w.Flush()
}

func abbrev(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

// cmdUpgrade re-fetches the stored source URL for <name>, hashes it, and
// compares to the installed ScriptSHA256. If the hash matches, no-op.
// Otherwise prompts (or honors --yes) and does a --force reinstall.
func cmdUpgrade(args []string) error {
	positionals, flags := splitPositionalFlags(args, nil)
	fs := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "don't prompt when source has changed")
	if err := fs.Parse(flags); err != nil {
		return err
	}
	if len(positionals) == 0 {
		return errors.New("upgrade: missing <name>")
	}
	name := positionals[0]
	if err := paths.ValidName(name); err != nil {
		return fmt.Errorf("upgrade: %w", err)
	}
	m, err := manifest.Load(name)
	if err != nil {
		return err
	}
	if m.Source == "" {
		return fmt.Errorf("upgrade: %q was installed from a local file (--from); no URL to re-fetch", name)
	}
	fmt.Printf("fure: fetching %s\n", m.Source)
	tmp, err := os.CreateTemp("", "fure-upgrade-*.sh")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	tmp.Close()
	defer os.Remove(tmpPath)
	if err := fetchForUpgrade(m.Source, tmpPath); err != nil {
		return fmt.Errorf("upgrade: fetch: %w", err)
	}
	newHash, hashErr := util.SHA256File(tmpPath)
	if hashErr != nil {
		return fmt.Errorf("upgrade: hash fetched script: %w", hashErr)
	}
	if newHash == "" {
		return fmt.Errorf("upgrade: fetched script could not be hashed")
	}
	if newHash == m.ScriptSHA256 {
		fmt.Printf("fure: %q already up to date (script sha256 matches)\n", name)
		return nil
	}
	fmt.Printf("fure: source changed\n  old: %s\n  new: %s\n", m.ScriptSHA256, newHash)
	if !*yes {
		fmt.Print("reinstall with the new script? [y/N] ")
		var ans string
		fmt.Scanln(&ans)
		if !strings.EqualFold(strings.TrimSpace(ans), "y") {
			fmt.Println("aborted")
			return nil
		}
	}
	_ = manifest.AppendJournal(manifest.JournalEntry{
		Time: time.Now().UTC(), Action: "upgrade", Package: name,
		Source: m.Source, Script: newHash,
		Note: fmt.Sprintf("script changed %s → %s", abbrev(m.ScriptSHA256, 12), abbrev(newHash, 12)),
	})
	// Pin the reinstall to the exact bytes we just fetched, displayed, and
	// got confirmation for. Without this the installer would re-fetch the
	// URL and a server could switch the script between review and run.
	return installer.Install(installer.Options{
		Name:           name,
		URL:            m.Source,
		ExpectedSHA256: newHash,
		Yes:            true,
		Force:          true,
		Stdout:         os.Stdout, Stderr: os.Stderr, Stdin: os.Stdin,
	})
}

// fetchForUpgrade is a local copy of installer.fetch; kept here so the cli
// doesn't need to export it. Uses the same 60s context deadline and the
// same truncation/empty/size guards.
func fetchForUpgrade(url, dst string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "fure-upgrade")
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
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(f, io.LimitReader(resp.Body, util.MaxScriptBytes+1))
	closeErr := f.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if n > util.MaxScriptBytes {
		return fmt.Errorf("script too large (max %d bytes)", util.MaxScriptBytes)
	}
	if resp.ContentLength >= 0 && n != resp.ContentLength {
		return fmt.Errorf("short read: got %d bytes, server declared %d", n, resp.ContentLength)
	}
	if n == 0 {
		return fmt.Errorf("empty body from %s", url)
	}
	return nil
}

// cmdClean walks every package's backup dir and reports files older than
// --older-than. With --yes, deletes them and clears the Backup field on
// the matching manifest entries (so restore knows the pre-image is gone).
func cmdClean(args []string) error {
	fs := flag.NewFlagSet("clean", flag.ContinueOnError)
	olderThan := fs.Duration("older-than", 0, "only prune backups older than this (e.g. 720h)")
	yes := fs.Bool("yes", false, "delete; without this we only report")
	if err := fs.Parse(args); err != nil {
		return err
	}
	idx, err := manifest.LoadIndex()
	if err != nil {
		return err
	}
	cutoff := time.Time{}
	if *olderThan > 0 {
		cutoff = time.Now().Add(-*olderThan)
	}
	type candidate struct {
		pkg, backup, path string
		age               time.Duration
		size              int64
	}
	var cands []candidate
	var totalBytes int64
	for name := range idx.Packages {
		m, err := manifest.Load(name)
		if err != nil {
			continue
		}
		for _, f := range m.Files {
			if f.Backup == "" {
				continue
			}
			bp := filepath.Join(manifest.BackupDir(name), f.Backup)
			st, err := os.Stat(bp)
			if err != nil {
				continue
			}
			if !cutoff.IsZero() && st.ModTime().After(cutoff) {
				continue
			}
			cands = append(cands, candidate{
				pkg: name, backup: f.Backup, path: bp,
				age: time.Since(st.ModTime()), size: st.Size(),
			})
			totalBytes += st.Size()
		}
	}
	if len(cands) == 0 {
		fmt.Println("no backups to prune")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "PACKAGE\tAGE\tSIZE\tBACKUP")
	for _, c := range cands {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n",
			c.pkg, c.age.Round(time.Hour), humanBytes(c.size), c.backup)
	}
	w.Flush()
	fmt.Printf("total: %d backups, %s\n", len(cands), humanBytes(totalBytes))
	if !*yes {
		fmt.Println("(dry run — pass --yes to actually delete)")
		return nil
	}
	// Remove files first, and only clear a manifest reference when the
	// removal actually succeeded (or the file was already gone). Clearing
	// on failure loses the only pointer to a still-existing backup; leaving
	// BackupUnreliable false after a successful removal would make a later
	// --restore-modified quietly treat a preimage-less Modified entry as a
	// metadata-only change and report it restored. Mark it unreliable
	// explicitly so the uninstaller refuses that fallback.
	removedByPkg := map[string]map[string]bool{}
	removeErrors := 0
	for _, c := range cands {
		err := os.Remove(c.path)
		if err != nil && !os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "clean: remove %s: %v\n", c.path, err)
			removeErrors++
			continue
		}
		if removedByPkg[c.pkg] == nil {
			removedByPkg[c.pkg] = map[string]bool{}
		}
		removedByPkg[c.pkg][c.backup] = true
	}
	cleaned := 0
	for _, rm := range removedByPkg {
		cleaned += len(rm)
	}
	for pkg, removed := range removedByPkg {
		m, err := manifest.Load(pkg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "clean: reload %s: %v\n", pkg, err)
			continue
		}
		for i := range m.Files {
			if removed[m.Files[i].Backup] {
				m.Files[i].Backup = ""
				m.Files[i].BackupUnreliable = true
			}
		}
		if err := m.Write(); err != nil {
			fmt.Fprintf(os.Stderr, "clean: update %s manifest: %v\n", pkg, err)
		}
	}
	_ = manifest.AppendJournal(manifest.JournalEntry{
		Time: time.Now().UTC(), Action: "clean",
		Note: fmt.Sprintf("pruned %d backups (%s)", cleaned, humanBytes(totalBytes)),
	})
	fmt.Printf("fure: cleaned %d backups (%s)\n", cleaned, humanBytes(totalBytes))
	if removeErrors > 0 {
		return fmt.Errorf("clean: %d backup(s) could not be removed", removeErrors)
	}
	return nil
}

// cmdGC removes package dirs under $FURE_HOME/packages/ that have no
// entry in index.json. These orphans are the residue of SIGKILLed or
// externally-killed installs that bypassed our defer cleanup.
func cmdGC(args []string) error {
	fs := flag.NewFlagSet("gc", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "delete orphans without confirming")
	if err := fs.Parse(args); err != nil {
		return err
	}
	idx, err := manifest.LoadIndex()
	if err != nil {
		return err
	}
	pkgsDir := paths.PackagesDir()
	entries, err := os.ReadDir(pkgsDir)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Println("no package dir — nothing to collect")
			return nil
		}
		return err
	}
	var orphans []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		// Dot dirs are active staging dirs (.staging-<name>-*) from a
		// concurrent install; never collect them out from under it.
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if _, ok := idx.Packages[e.Name()]; !ok {
			orphans = append(orphans, e.Name())
		}
	}
	if len(orphans) == 0 {
		fmt.Println("no orphans")
		return nil
	}
	fmt.Println("orphaned package dirs:")
	for _, o := range orphans {
		fmt.Printf("  %s (%s)\n", o, filepath.Join(pkgsDir, o))
	}
	if !*yes {
		fmt.Print("delete them? [y/N] ")
		var ans string
		fmt.Scanln(&ans)
		if !strings.EqualFold(strings.TrimSpace(ans), "y") {
			fmt.Println("aborted")
			return nil
		}
	}
	errs := 0
	for _, o := range orphans {
		if err := os.RemoveAll(filepath.Join(pkgsDir, o)); err != nil {
			fmt.Fprintf(os.Stderr, "remove %s: %v\n", o, err)
			errs++
		}
	}
	removed := len(orphans) - errs
	_ = manifest.AppendJournal(manifest.JournalEntry{
		Time: time.Now().UTC(), Action: "gc",
		Note: fmt.Sprintf("removed %d / %d orphans", removed, len(orphans)),
	})
	fmt.Printf("gc: removed %d / %d orphans\n", removed, len(orphans))
	return nil
}

func cmdUninstall(args []string) error {
	positionals, flags := splitPositionalFlags(args, nil)
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	restore := fs.Bool("restore-modified", false, "revert modified files and resurrect deleted ones")
	force := fs.Bool("force", false, "proceed even if drift is detected")
	dryRun := fs.Bool("dry-run", false, "report what would change without touching the filesystem")
	noSvc := fs.Bool("no-service-cleanup", false, "don't stop/disable systemd units or reload udev/cron before deleting their files")
	emitJSON := fs.Bool("json", false, "one-line JSON summary in place of chatty output")
	if err := fs.Parse(flags); err != nil {
		return err
	}
	if len(positionals) == 0 {
		return errors.New("uninstall: missing <name>")
	}
	if err := paths.ValidName(positionals[0]); err != nil {
		return fmt.Errorf("uninstall: %w", err)
	}
	rep, err := uninstaller.Uninstall(uninstaller.Options{
		Name:             positionals[0],
		RestoreModified:  *restore,
		Force:            *force,
		DryRun:           *dryRun,
		NoServiceCleanup: *noSvc,
		JSON:             *emitJSON,
		Stdout:           os.Stdout,
		Stderr:           os.Stderr,
	})
	if err != nil {
		return err
	}
	// A partial uninstall (any rep.Errors, which also flips
	// StatePreserved) must surface as a non-zero exit so --json
	// pipelines and CI don't silently pass over "1 error(s)
	// ... package preserved". The headline message already went
	// to stderr; the error here is the scripting signal.
	if rep != nil && len(rep.Errors) > 0 {
		return fmt.Errorf("uninstall of %q finished with %d error(s)", positionals[0], len(rep.Errors))
	}
	return nil
}

// cmdDrift reports what has changed on disk since a package was installed:
// files recorded in the manifest that are now missing or have a different
// hash, plus new files found under the directories the install created
// (self-update droppings, first-run config files). Read-only.
func cmdDrift(args []string) error {
	positionals, flags := splitPositionalFlags(args, map[string]bool{
		"--roots": true, "-roots": true,
	})
	fs := flag.NewFlagSet("drift", flag.ContinueOnError)
	rootsFlag := fs.String("roots", "",
		"colon-separated extra dirs to scan for new files (otherwise: dirs created by the install)")
	all := fs.Bool("all", false, "scan every install's dirs, not just one package")
	noAuto := fs.Bool("no-auto-roots", false, "skip the automatic ~/.cache/<name>, ~/.config/<name>, ~/.local/share/<name>, ~/.local/state/<name> probe")
	emitJSON := fs.Bool("json", false, "output a JSON array of per-package drift reports")
	if err := fs.Parse(flags); err != nil {
		return err
	}
	if !*all && len(positionals) == 0 {
		return errors.New("drift: missing <name> (or pass --all)")
	}
	var names []string
	if *all {
		idx, err := manifest.LoadIndex()
		if err != nil {
			return err
		}
		for n := range idx.Packages {
			names = append(names, n)
		}
		sort.Strings(names)
	} else {
		names = positionals
	}
	autoRoots := !*noAuto
	if *emitJSON {
		type report struct {
			Name    string   `json:"name"`
			Tracked int      `json:"tracked"`
			Dirs    int      `json:"dirs"`
			Missing []string `json:"missing"`
			Changed []string `json:"changed"`
			UserMod []string `json:"user_modified"`
			New     []string `json:"new"`
			Err     string   `json:"error,omitempty"`
		}
		var out []report
		for _, name := range names {
			r := computeDrift(name, mergeRoots(*rootsFlag, name, autoRoots))
			rep := report{
				Name:    name,
				Tracked: r.tracked,
				Dirs:    r.dirs,
				Missing: nilSafe(r.missing),
				Changed: nilSafe(r.changed),
				UserMod: nilSafe(r.userMod),
				New:     nilSafe(r.newFiles),
			}
			if r.err != nil {
				rep.Err = r.err.Error()
			}
			out = append(out, rep)
		}
		return writeJSON(out)
	}
	for _, name := range names {
		if err := reportDrift(name, mergeRoots(*rootsFlag, name, autoRoots)); err != nil {
			fmt.Fprintf(os.Stderr, "fure: drift %s: %v\n", name, err)
		}
	}
	return nil
}

// mergeRoots combines the user-supplied --roots value with automatic
// per-package runtime dirs: ~/.cache/<name>, ~/.config/<name>,
// ~/.local/share/<name>, ~/.local/state/<name>. Only dirs that actually
// exist are included — WalkDir on a missing dir is cheap but we'd rather
// not log misleading "nothing new" lines.
func mergeRoots(userRoots, name string, auto bool) string {
	parts := []string{}
	if userRoots != "" {
		parts = append(parts, userRoots)
	}
	if auto {
		home := paths.EffectiveHome()
		if home != "" {
			for _, p := range []string{
				filepath.Join(home, ".cache", name),
				filepath.Join(home, ".config", name),
				filepath.Join(home, ".local", "share", name),
				filepath.Join(home, ".local", "state", name),
			} {
				if st, err := os.Stat(p); err == nil && st.IsDir() {
					parts = append(parts, p)
				}
			}
		}
	}
	return strings.Join(parts, ":")
}

func nilSafe(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// driftResult holds the raw numbers from a single drift computation so
// both the text and JSON renderers can share one pass.
type driftResult struct {
	tracked, dirs                       int
	missing, changed, userMod, newFiles []string
	err                                 error
}

func computeDrift(name, extraRoots string) driftResult {
	m, err := manifest.Load(name)
	if err != nil {
		return driftResult{err: err}
	}
	tracked := map[string]manifest.File{}
	dirs := map[string]bool{}
	for _, f := range m.Files {
		tracked[f.Path] = f
		if f.IsDir && f.Op == manifest.Created {
			dirs[f.Path] = true
		}
	}
	var r driftResult
	r.tracked = len(tracked) - len(dirs)
	r.dirs = len(dirs)
	for _, f := range m.Files {
		if f.IsDir {
			continue
		}
		st, err := os.Lstat(f.Path)
		if err != nil {
			if os.IsNotExist(err) && f.Op == manifest.Created {
				r.missing = append(r.missing, f.Path)
			}
			continue
		}
		if st.IsDir() {
			continue
		}
		var expected string
		switch f.Op {
		case manifest.Created:
			expected = f.SHA256
		case manifest.Modified:
			expected = f.PostSHA256
		}
		if expected == "" {
			continue
		}
		cur, _ := util.SHA256File(f.Path)
		if cur == "" || cur == expected {
			continue
		}
		if f.Op == manifest.Modified {
			r.userMod = append(r.userMod, f.Path)
		} else {
			r.changed = append(r.changed, f.Path)
		}
	}
	roots := map[string]bool{}
	for d := range dirs {
		roots[d] = true
	}
	if extraRoots != "" {
		for _, p := range strings.Split(extraRoots, ":") {
			if p != "" {
				roots[p] = true
			}
		}
	}
	for root := range roots {
		filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if _, ok := tracked[p]; !ok {
				r.newFiles = append(r.newFiles, p)
			}
			return nil
		})
	}
	sort.Strings(r.missing)
	sort.Strings(r.changed)
	sort.Strings(r.userMod)
	sort.Strings(r.newFiles)
	return r
}

func reportDrift(name, extraRoots string) error {
	r := computeDrift(name, extraRoots)
	if r.err != nil {
		return r.err
	}
	missing, changed, userMod, newFiles := r.missing, r.changed, r.userMod, r.newFiles

	fmt.Printf("drift %q — tracked %d files, %d dirs\n", name, r.tracked, r.dirs)
	if len(missing)+len(changed)+len(userMod)+len(newFiles) == 0 {
		fmt.Println("  no drift")
		return nil
	}
	if len(missing) > 0 {
		fmt.Printf("  missing (%d) — tracked files now gone:\n", len(missing))
		for _, p := range missing {
			fmt.Printf("    %s\n", p)
		}
	}
	if len(changed) > 0 {
		fmt.Printf("  changed (%d) — tracked files with a different hash now:\n", len(changed))
		for _, p := range changed {
			fmt.Printf("    %s\n", p)
		}
	}
	if len(userMod) > 0 {
		fmt.Printf("  user-edited (%d) — files you'd restored-from-modified are different now:\n", len(userMod))
		for _, p := range userMod {
			fmt.Printf("    %s\n", p)
		}
	}
	if len(newFiles) > 0 {
		fmt.Printf("  new (%d) — files inside install dirs that weren't there at install time:\n", len(newFiles))
		for _, p := range newFiles {
			fmt.Printf("    %s\n", p)
		}
		fmt.Println("  (these look like self-updates or first-run files; `fure uninstall` won't remove them)")
	}
	return nil
}

// cmdDryRun is implemented in dryrun.go (feature #44). Placeholder: the
// compile guard; the real implementation is defined there.
func cmdDryRun(args []string) error { return cmdDryRunImpl(args) }

// cmdLock writes a fure.lock entry for one or more installed packages.
// The lockfile pins the script's sha256 so a later `fure install --lock`
// refuses to proceed if the URL now serves different bytes.
//
//	fure lock <name> [<name> ...]          # append to ./fure.lock
//	fure lock --out other.lock <name>      # append to a chosen path
//	fure lock --all                        # pin every installed package
func cmdLock(args []string) error {
	positionals, flags := splitPositionalFlags(args, map[string]bool{
		"--out": true, "-out": true,
	})
	fs := flag.NewFlagSet("lock", flag.ContinueOnError)
	out := fs.String("out", "fure.lock", "lockfile to update (created if missing)")
	all := fs.Bool("all", false, "lock every installed package")
	emitJSON := fs.Bool("json", false, "print the new lockfile entries as JSON")
	if err := fs.Parse(flags); err != nil {
		return err
	}
	if !*all && len(positionals) == 0 {
		return errors.New("lock: missing <name> (or pass --all)")
	}
	var names []string
	if *all {
		idx, err := manifest.LoadIndex()
		if err != nil {
			return err
		}
		for n := range idx.Packages {
			names = append(names, n)
		}
		sort.Strings(names)
	} else {
		names = positionals
	}

	lock, err := lockfile.Load(*out)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if lock == nil {
		lock = lockfile.New()
	}

	var added []lockfile.Entry
	for _, name := range names {
		m, err := manifest.Load(name)
		if err != nil {
			fmt.Fprintf(os.Stderr, "lock: %s: %v\n", name, err)
			continue
		}
		if m.ScriptSHA256 == "" {
			fmt.Fprintf(os.Stderr, "lock: %s: manifest has no script_sha256 (old install?)\n", name)
			continue
		}
		src := m.Source
		if src == "" {
			src = "file:" + name
		}
		e := lockfile.Entry{
			Name:         name,
			Source:       src,
			ScriptSHA256: m.ScriptSHA256,
		}
		lock.Set(e)
		added = append(added, e)
	}
	if err := lock.Save(*out); err != nil {
		return err
	}
	if *emitJSON {
		b, _ := json.Marshal(added)
		fmt.Println(string(b))
	} else {
		fmt.Printf("lock: %s updated with %d entry/entries\n", *out, len(added))
		for _, e := range added {
			fmt.Printf("  %s = %s  (from %s)\n", e.Name, e.ScriptSHA256, e.Source)
		}
	}
	return nil
}

// extractJSONFlag strips --json / -json from args and returns (jsonOn, rest).
// Makes retrofitting every read-only command trivial — each command just
// checks the bool and dispatches to a JSON writer at the end. Any "value"
// flags of your own still get splitPositionalFlags treatment; this one is
// a boolean-only shortcut.
func extractJSONFlag(args []string) (bool, []string) {
	out := make([]string, 0, len(args))
	on := false
	for _, a := range args {
		if a == "--json" || a == "-json" {
			on = true
			continue
		}
		out = append(out, a)
	}
	return on, out
}

// writeJSON marshals v and writes it as one newline-terminated line on
// stdout. Scripts can pipe fure's output through `jq`.
func writeJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}

// splitPositionalFlags separates positional args from flags, understanding
// which flags take a value (passed in valueFlags). Supports --flag=value too.
func splitPositionalFlags(args []string, valueFlags map[string]bool) (pos, flags []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			if valueFlags[a] && !strings.Contains(a, "=") && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		pos = append(pos, a)
	}
	return pos, flags
}

var _ = paths.DataDir
