package cli

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/l1c7/fure/internal/manifest"
	"github.com/l1c7/fure/internal/util"
)

// TestRunUnknownCommand covers the default branch of the top-level
// dispatcher — a typo at the command position returns a clean error
// rather than panicking or executing something adjacent.
func TestRunUnknownCommand(t *testing.T) {
	err := Run([]string{"instalp"})
	if err == nil {
		t.Fatal("Run([instalp]) returned nil; expected unknown-command error")
	}
	if !strings.Contains(err.Error(), "unknown command") {
		t.Errorf("err = %v, want unknown-command error", err)
	}
}

// TestRunHelpAndEmpty confirms the "show usage" paths return nil
// instead of errors. The CLI uses exit-code 0 for these.
func TestRunHelpAndEmpty(t *testing.T) {
	for _, args := range [][]string{nil, {"help"}, {"--help"}, {"-h"}} {
		if err := Run(args); err != nil {
			t.Errorf("Run(%v) err = %v, want nil", args, err)
		}
	}
}

// TestRunVersion proves `fure version`, `fure --version`, and
// `fure -version` all route to the version print path and return
// without a subcommand being dispatched. A regression here would
// mean the version flag got intercepted at the wrong argv position
// (the exact bug the earlier "sandbox run uv --version" fix
// addressed — version must ONLY fire at args[0]).
func TestRunVersion(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"--version"}, {"-version"}} {
		if err := Run(args); err != nil {
			t.Errorf("Run(%v) err = %v, want nil", args, err)
		}
	}
}

// TestRunRejectsTraversalNames is the CLI-level regression test for
// the P0 "fure sandbox uninstall ../../victim" attack. Every command
// that takes a name positional must bounce invalid names BEFORE any
// filesystem op runs. We assert on the error wrap format since
// users and tooling grep for "invalid name".
func TestRunRejectsTraversalNames(t *testing.T) {
	cases := [][]string{
		{"uninstall", "../../victim"},
		{"sandbox", "uninstall", "../../victim"},
		{"adopt", "../../victim"},
		{"upgrade", "../../victim"},
	}
	for _, args := range cases {
		err := Run(args)
		if err == nil {
			t.Errorf("Run(%v) returned nil; expected invalid-name error", args)
			continue
		}
		if !strings.Contains(err.Error(), "invalid name") {
			t.Errorf("Run(%v) err = %v, want \"invalid name\" wrapped", args, err)
		}
	}
}

// TestRunInstallRejectsBadName covers the install path specifically.
// install has a bunch of flag parsing in front of the name check; we
// make sure the validation still fires regardless of how flags are
// positioned.
func TestRunInstallRejectsBadName(t *testing.T) {
	cases := [][]string{
		{"install", "../bad", "--from", "/nonexistent"},
		{"install", "name with space", "--from", "/nonexistent"},
		{"install", ".hidden", "--from", "/nonexistent"},
	}
	for _, args := range cases {
		err := Run(args)
		if err == nil {
			t.Errorf("Run(%v) returned nil; expected invalid-name error", args)
			continue
		}
		if !strings.Contains(err.Error(), "invalid name") {
			t.Errorf("Run(%v) err = %v, want invalid-name error", args, err)
		}
	}
}

// TestRunSandboxRunRejectsBadName specifically covers cmdSandboxRun —
// it has a hand-rolled argv parser (not the generic flag splitter) so
// the name-validation wiring there is a separate code path.
func TestRunSandboxRunRejectsBadName(t *testing.T) {
	err := Run([]string{"sandbox", "run", "../../etc"})
	if err == nil {
		t.Fatal("expected invalid-name error")
	}
	if !strings.Contains(err.Error(), "invalid name") {
		t.Errorf("err = %v, want invalid-name error", err)
	}
}

// captureStdout runs fn with os.Stdout redirected to a pipe and returns
// what was written. cmdShow/cmdList write straight to os.Stdout (show's
// deferred sections use fmt.Printf), so this is how we assert on their
// text output without spawning a subprocess.
func captureStdout(t *testing.T, fn func() error) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	runErr := fn()
	_ = w.Close()
	os.Stdout = old
	out, readErr := io.ReadAll(r)
	_ = r.Close()
	if runErr != nil {
		t.Fatalf("command failed: %v", runErr)
	}
	if readErr != nil {
		t.Fatalf("read captured stdout: %v", readErr)
	}
	return string(out)
}

// TestShowAndListSurfaceIncompleteTrackingAndLiveness guards the CLI
// side of the daemon fix: `list` must mark incomplete manifests, `show`
// must warn that the file list is a lower bound, and daemon liveness
// must use the recorded start time (an exited process must not be
// labelled "still running"; a legacy record with no start time must be
// "unknown", not assumed alive).
func TestShowAndListSurfaceIncompleteTrackingAndLiveness(t *testing.T) {
	t.Setenv("FURE_HOME", t.TempDir())
	self := os.Getpid()
	start := util.ProcStartTime(self)
	if start == 0 {
		t.Fatal("ProcStartTime(self) = 0")
	}
	m := &manifest.Manifest{
		Name:               "inc",
		InstalledAt:        time.Now().UTC(),
		TrackingIncomplete: true,
		SpawnedDaemons: []manifest.Daemon{
			{PID: self, StartTime: start, Cmdline: "alive-process"},
			{PID: 99999999, StartTime: 1, Cmdline: "dead-process"},
			{PID: 12345, Cmdline: "legacy-process"},
		},
	}
	if err := m.Write(); err != nil {
		t.Fatal(err)
	}
	idx, err := manifest.LoadIndex()
	if err != nil {
		t.Fatal(err)
	}
	idx.Upsert(m)
	if err := idx.Save(); err != nil {
		t.Fatal(err)
	}

	showOut := captureStdout(t, func() error { return cmdShow([]string{"inc"}) })
	for _, want := range []string{
		"tracking incomplete:",
		"lower bound",
		"alive-process",
		"[still running]",
		"dead-process",
		"[exited]",
		"legacy-process",
		"[liveness unknown",
	} {
		if !strings.Contains(showOut, want) {
			t.Errorf("show output missing %q:\n%s", want, showOut)
		}
	}
	sawIncompleteStatus := false
	for _, line := range strings.Split(showOut, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "status" && f[1] == "tracking_incomplete" {
			sawIncompleteStatus = true
		}
		if strings.Contains(line, "dead-process") && strings.Contains(line, "[still running]") {
			t.Errorf("dead daemon labelled still running: %q", line)
		}
		if strings.Contains(line, "legacy-process") && strings.Contains(line, "[still running]") {
			t.Errorf("legacy daemon without start time labelled still running: %q", line)
		}
	}

	if !sawIncompleteStatus {
		t.Errorf("show status row missing tracking_incomplete:\n%s", showOut)
	}

	listOut := captureStdout(t, func() error { return cmdList(nil) })
	if !strings.Contains(listOut, "inc") || !strings.Contains(listOut, "incomplete") {
		t.Errorf("list output missing incomplete status for inc:\n%s", listOut)
	}
}

func TestRunGCKeepsActiveStagingDirs(t *testing.T) {
	home := t.TempDir()
	t.Setenv("FURE_HOME", home)
	pkgs := filepath.Join(home, "packages")
	orphan := filepath.Join(pkgs, "orphan")
	staging := filepath.Join(pkgs, ".staging-demo-123")
	for _, d := range []string{orphan, staging} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "f"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	_ = captureStdout(t, func() error { return Run([]string{"gc", "--yes"}) })
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatalf("orphan dir was not collected: err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(staging, "f")); err != nil {
		t.Fatalf("active .staging dir was collected: %v", err)
	}
}

func TestUpgradePinsFetchedScriptHash(t *testing.T) {
	home := t.TempDir()
	t.Setenv("FURE_HOME", home)
	var requests int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if requests == 1 {
			_, _ = io.WriteString(w, "#!/bin/sh\necho reviewed > /dev/null\n")
			return
		}
		_, _ = io.WriteString(w, "#!/bin/sh\necho changed > /dev/null\n")
	}))
	defer srv.Close()

	m := &manifest.Manifest{
		Name: "demo", Source: srv.URL, InstalledAt: time.Now().UTC(),
		ScriptSHA256: "oldhash",
	}
	if err := m.Write(); err != nil {
		t.Fatal(err)
	}
	idx, _ := manifest.LoadIndex()
	idx.Upsert(m)
	if err := idx.Save(); err != nil {
		t.Fatal(err)
	}
	err := Run([]string{"upgrade", "demo", "--yes"})
	if err == nil {
		t.Fatal("upgrade accepted a script whose hash changed between review and install")
	}
	if !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("upgrade err = %v, want hash mismatch", err)
	}
	if requests < 2 {
		t.Fatalf("expected upgrade to fetch twice (review + install), got %d requests", requests)
	}
}

func TestCleanMarksPrunedBackupsUnreliable(t *testing.T) {
	home := t.TempDir()
	t.Setenv("FURE_HOME", home)
	m := &manifest.Manifest{Name: "cleanpkg", InstalledAt: time.Now().UTC(), Files: []manifest.File{{
		Path: "/opt/cleanpkg/rc", Op: manifest.Modified, Backup: "preimage.bak",
		AddedLines: []string{"line"},
	}}}
	if err := m.Write(); err != nil {
		t.Fatal(err)
	}
	backupDir := manifest.BackupDir("cleanpkg")
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		t.Fatal(err)
	}
	backupFile := filepath.Join(backupDir, "preimage.bak")
	if err := os.WriteFile(backupFile, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	idx, _ := manifest.LoadIndex()
	idx.Upsert(m)
	if err := idx.Save(); err != nil {
		t.Fatal(err)
	}
	_ = captureStdout(t, func() error {
		return Run([]string{"clean", "--yes"})
	})
	if _, err := os.Stat(backupFile); !os.IsNotExist(err) {
		t.Fatalf("backup not removed: %v", err)
	}
	got, err := manifest.Load("cleanpkg")
	if err != nil {
		t.Fatal(err)
	}
	f := got.Files[0]
	if f.Backup != "" {
		t.Errorf("Backup still set after clean: %q", f.Backup)
	}
	if !f.BackupUnreliable {
		t.Error("clean cleared Backup without setting BackupUnreliable")
	}
}

func TestCleanKeepsBackupRefWhenRemovalFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory write permissions")
	}
	home := t.TempDir()
	t.Setenv("FURE_HOME", home)
	m := &manifest.Manifest{Name: "cleanfail", InstalledAt: time.Now().UTC(), Files: []manifest.File{{
		Path: "/opt/cleanfail/rc", Op: manifest.Modified, Backup: "preimage.bak",
	}}}
	if err := m.Write(); err != nil {
		t.Fatal(err)
	}
	backupDir := manifest.BackupDir("cleanfail")
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		t.Fatal(err)
	}
	backupFile := filepath.Join(backupDir, "preimage.bak")
	if err := os.WriteFile(backupFile, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(backupDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(backupDir, 0o755) })
	idx, _ := manifest.LoadIndex()
	idx.Upsert(m)
	if err := idx.Save(); err != nil {
		t.Fatal(err)
	}
	runErr := Run([]string{"clean", "--yes"})
	if runErr == nil {
		t.Fatal("clean reported success although backup removal failed")
	}
	got, err := manifest.Load("cleanfail")
	if err != nil {
		t.Fatal(err)
	}
	f := got.Files[0]
	if f.Backup != "preimage.bak" {
		t.Errorf("clean cleared Backup even though removal failed: %q", f.Backup)
	}
	if f.BackupUnreliable {
		t.Error("clean marked BackupUnreliable although the backup is still present")
	}
	if _, err := os.Stat(backupFile); err != nil {
		t.Fatalf("backup disappeared despite readonly dir: %v", err)
	}
}
