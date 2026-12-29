// Package cli routes subcommands.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/ferret/ferret/internal/installer"
	"github.com/ferret/ferret/internal/manifest"
	"github.com/ferret/ferret/internal/paths"
	"github.com/ferret/ferret/internal/uninstaller"
	"github.com/ferret/ferret/internal/util"
)

const usage = `ferret — tracked curl|bash installer (codename)

Usage:
  ferret install <name> <url>        fetch + run under tracking
  ferret install <name> --from FILE  run a local script instead
  ferret list                        installed packages
  ferret files <name>                files owned by a package
  ferret which <path>                which package owns this path?
  ferret verify <name>               hash-check against the manifest
  ferret diff <name>                 show drift and missing files
  ferret uninstall <name>            remove CREATED files
      --restore-modified             also revert MODIFIED / resurrect DELETED
      --force                        proceed even if drift is detected
      --dry-run                      print the plan without touching anything
  ferret gc                          remove orphaned package dirs with no index entry
      --yes                          delete without confirming

Common flags for install:
  --from FILE     use a local script instead of a URL
  --review        page the script before running
  --yes           skip the confirmation prompt
  --force         reinstall over an existing package
  --no-vt         skip VirusTotal check even if FERRET_VT_API_KEY is set
  --shell SHELL   interpreter (default: bash)
  --timeout DUR   kill the install if it exceeds DUR (e.g. 10m); 0 = unlimited

Environment:
  FERRET_HOME           override data dir (default: $XDG_DATA_HOME/ferret)
  FERRET_VT_API_KEY     enables VirusTotal lookup before install
`

func Run(args []string) error {
	if len(args) == 0 {
		fmt.Print(usage)
		return nil
	}
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Print(usage)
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
	case "gc":
		return cmdGC(args[1:])
	default:
		return fmt.Errorf("unknown command %q (try `ferret help`)", args[0])
	}
}

func cmdInstall(args []string) error {
	positionals, flags := splitPositionalFlags(args, map[string]bool{
		"--from": true, "-from": true, "--shell": true, "-shell": true,
		"--timeout": true, "-timeout": true,
	})
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	from := fs.String("from", "", "local script path")
	review := fs.Bool("review", false, "page the script before running")
	yes := fs.Bool("yes", false, "skip confirmation")
	force := fs.Bool("force", false, "reinstall over an existing package")
	noVT := fs.Bool("no-vt", false, "skip VirusTotal check even if FERRET_VT_API_KEY is set")
	shell := fs.String("shell", "bash", "interpreter")
	timeout := fs.Duration("timeout", 0, "kill the install if it exceeds this (e.g. 10m, 2h); 0 = unlimited")
	if err := fs.Parse(flags); err != nil {
		return err
	}
	if len(positionals) == 0 {
		return errors.New("install: missing <name>")
	}
	name := positionals[0]
	url := ""
	if *from == "" {
		if len(positionals) < 2 {
			return errors.New("install: missing <url> (or pass --from FILE)")
		}
		url = positionals[1]
	}
	return installer.Install(installer.Options{
		Name:    name,
		URL:     url,
		File:    *from,
		Review:  *review,
		Yes:     *yes,
		Force:   *force,
		NoVT:    *noVT,
		Shell:   *shell,
		Timeout: *timeout,
		Stdout:  os.Stdout,
		Stderr:  os.Stderr,
		Stdin:   os.Stdin,
	})
}

func cmdList(_ []string) error {
	idx, err := manifest.LoadIndex()
	if err != nil {
		return err
	}
	entries := idx.ListSorted()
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
		if e.InstallFailed {
			status = "failed"
		}
		fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\n", e.Name, status, e.FileCount, e.InstalledAt.Local().Format(time.RFC3339), src)
	}
	return w.Flush()
}

func cmdFiles(args []string) error {
	if len(args) == 0 {
		return errors.New("files: missing <name>")
	}
	m, err := manifest.Load(args[0])
	if err != nil {
		return err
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
	if len(args) == 0 {
		return errors.New("verify: missing <name>")
	}
	m, err := manifest.Load(args[0])
	if err != nil {
		return err
	}
	bad := 0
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
			fmt.Printf("missing: %s\n", f.Path)
			bad++
			continue
		}
		cur, _ := util.SHA256File(f.Path)
		if want != "" && cur != want {
			fmt.Printf("drift:   %s\n", f.Path)
			bad++
		}
	}
	if bad == 0 {
		fmt.Printf("ok: %d files match\n", len(m.Files))
	} else {
		fmt.Printf("%d file(s) drifted or missing\n", bad)
	}
	return nil
}

func cmdDiff(args []string) error { return cmdVerify(args) }

// cmdWhich scans every installed manifest for the given path. A path may be
// owned by more than one package when installs share a file (completion
// script, binary shim, etc.); the output lists each owner on its own line.
func cmdWhich(args []string) error {
	if len(args) == 0 {
		return errors.New("which: missing <path>")
	}
	needle := args[0]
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

// cmdGC removes package dirs under $FERRET_HOME/packages/ that have no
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
	fmt.Printf("gc: removed %d / %d orphans\n", len(orphans)-errs, len(orphans))
	return nil
}

func cmdUninstall(args []string) error {
	positionals, flags := splitPositionalFlags(args, nil)
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	restore := fs.Bool("restore-modified", false, "revert modified files and resurrect deleted ones")
	force := fs.Bool("force", false, "proceed even if drift is detected")
	dryRun := fs.Bool("dry-run", false, "report what would change without touching the filesystem")
	if err := fs.Parse(flags); err != nil {
		return err
	}
	if len(positionals) == 0 {
		return errors.New("uninstall: missing <name>")
	}
	_, err := uninstaller.Uninstall(uninstaller.Options{
		Name:            positionals[0],
		RestoreModified: *restore,
		Force:           *force,
		DryRun:          *dryRun,
		Stdout:          os.Stdout,
		Stderr:          os.Stderr,
	})
	return err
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
