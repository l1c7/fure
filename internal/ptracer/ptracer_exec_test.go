//go:build linux && amd64

package ptracer

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/l1c7/fure/internal/manifest"
	"github.com/l1c7/fure/internal/util"
)

// allowTempDir makes IsBlacklisted return false for paths under dir
// for the duration of the test, so the tracer actually records what
// our fixtures touch. Without this the tracer silently drops /tmp
// paths on the ground that they're transient state.
func allowTempDir(t *testing.T, dir string) {
	t.Helper()
	prev := os.Getenv("FURE_ALLOW_PREFIXES")
	if err := os.Setenv("FURE_ALLOW_PREFIXES", dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Setenv("FURE_ALLOW_PREFIXES", prev) })
}

func findFile(files []manifest.File, path string) (manifest.File, bool) {
	for _, f := range files {
		if f.Path == path {
			return f, true
		}
	}
	return manifest.File{}, false
}

// TestRunCapturesCreateModifyDelete execs a short shell script under
// the tracer and verifies the manifest records a Created + a
// Modified + a Deleted entry with correct hashes and pre-images.
// This is the smoke test for the whole tracer path.
func TestRunCapturesCreateModifyDelete(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no /bin/sh available")
	}
	work := t.TempDir()
	backup := t.TempDir()
	allowTempDir(t, work)

	created := filepath.Join(work, "fresh.txt")
	modified := filepath.Join(work, "existing.txt")
	deleted := filepath.Join(work, "goner.txt")

	if err := os.WriteFile(modified, []byte("baseline\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(deleted, []byte("delete-me\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(deleted, 0o640); err != nil {
		t.Fatal(err)
	}
	deletedXattr := syscall.Setxattr(deleted, "user.fure_test", []byte("before"), 0) == nil
	if deletedXattr {
		t.Cleanup(func() { _ = syscall.Removexattr(deleted, "user.fure_test") })
	}

	script := "set -e\n" +
		"echo new > " + created + "\n" +
		"echo added >> " + modified + "\n" +
		"rm " + deleted + "\n"

	res, err := Run(Options{
		Command: []string{"/bin/sh", "-c", script},
		WorkDir: work,
	}, backup)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitErr != nil {
		t.Fatalf("install script errored: %v", res.ExitErr)
	}

	// Created.
	if f, ok := findFile(res.Files, created); !ok {
		t.Errorf("no manifest entry for %s", created)
	} else if f.Op != manifest.Created {
		t.Errorf("%s Op = %q, want Created", created, f.Op)
	} else if f.SHA256 == "" {
		t.Errorf("%s has no SHA256", created)
	}

	// Modified.
	if f, ok := findFile(res.Files, modified); !ok {
		t.Errorf("no manifest entry for %s", modified)
	} else {
		if f.Op != manifest.Modified {
			t.Errorf("%s Op = %q, want Modified", modified, f.Op)
		}
		if f.PreSHA256 == "" || f.PostSHA256 == "" {
			t.Errorf("%s missing hashes pre=%q post=%q", modified, f.PreSHA256, f.PostSHA256)
		}
		if f.PreSHA256 == f.PostSHA256 {
			t.Errorf("%s pre and post hash identical; should differ after >>", modified)
		}
	}

	// Deleted.
	if f, ok := findFile(res.Files, deleted); !ok {
		t.Errorf("no manifest entry for %s", deleted)
	} else {
		if f.Op != manifest.Deleted {
			t.Errorf("%s Op = %q, want Deleted", deleted, f.Op)
		}
		if f.PreMode != "0640" {
			t.Errorf("%s PreMode = %q, want 0640", deleted, f.PreMode)
		}
		if f.PreUID != os.Getuid() || f.PreGID != os.Getgid() {
			t.Errorf("%s PreUID/PreGID = %d/%d, want %d/%d", deleted, f.PreUID, f.PreGID, os.Getuid(), os.Getgid())
		}
		if deletedXattr && f.PreXattrs["user.fure_test"] == "" {
			t.Errorf("%s PreXattrs missing user.fure_test: %v", deleted, f.PreXattrs)
		}
		if f.Backup == "" {
			t.Errorf("%s has no backup for resurrection", deleted)
		} else if b, err := os.ReadFile(filepath.Join(backup, f.Backup)); err != nil || string(b) != "delete-me\n" {
			t.Errorf("%s backup = %q, err %v; want delete-me", deleted, b, err)
		}
	}
}

// TestRunPrescanAndTrackerBackupsDoNotCollide covers the old flattening
// scheme where "/users/alice/.bashrc" and "/users/alice_.bashrc" both
// mapped to "users_alice_.bashrc". Prescan and the live tracer used
// separate used-name maps, so the later snapshot could overwrite the
// prescanned dotfile's backup and both manifest entries shared a name.
func TestRunPrescanAndTrackerBackupsDoNotCollide(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no /bin/sh available")
	}
	work := t.TempDir()
	backup := t.TempDir()
	allowTempDir(t, work)

	dirA := filepath.Join(work, "users", "alice")
	if err := os.MkdirAll(dirA, 0o755); err != nil {
		t.Fatal(err)
	}
	pathA := filepath.Join(dirA, ".bashrc")
	pathB := filepath.Join(work, "users", "alice_.bashrc")
	if err := os.WriteFile(pathA, []byte("A original\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pathB, []byte("B original\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	nameA := util.BackupFilename(pathA)
	if err := os.WriteFile(filepath.Join(backup, nameA), []byte("A original\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	shaA, _ := util.SHA256File(pathA)
	prescan := map[string]*PrescanEntry{
		pathA: {
			Exists: true, SHA256: shaA, Mode: "0640", ModeBits: 0o640,
			UID: os.Getuid(), GID: os.Getgid(), Backup: nameA,
		},
	}
	script := "set -e\n" +
		"echo more >> " + pathA + "\n" +
		"echo more >> " + pathB + "\n"

	res, err := Run(Options{
		Command: []string{"/bin/sh", "-c", script},
		WorkDir: work,
		Prescan: prescan,
	}, backup)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitErr != nil {
		t.Fatalf("script failed: %v", res.ExitErr)
	}
	fa, okA := findFile(res.Files, pathA)
	fb, okB := findFile(res.Files, pathB)
	if !okA || !okB {
		t.Fatalf("missing entries: A=%v B=%v files=%+v", okA, okB, res.Files)
	}
	if fa.Backup == "" || fb.Backup == "" {
		t.Fatalf("missing backups: A=%q B=%q", fa.Backup, fb.Backup)
	}
	if fa.Backup == fb.Backup {
		t.Fatalf("colliding backup names: both entries use %q", fa.Backup)
	}
	if b, _ := os.ReadFile(filepath.Join(backup, fa.Backup)); string(b) != "A original\n" {
		t.Errorf("A backup = %q, want A original", b)
	}
	if b, _ := os.ReadFile(filepath.Join(backup, fb.Backup)); string(b) != "B original\n" {
		t.Errorf("B backup = %q, want B original", b)
	}
}

// TestRunRecordsChmod exercises the chmod path (sysChmod + the new
// sysFchmod/sysFchmodat2 handlers). Running chmod on a tracked file
// should surface as a Modified entry with PreMode set.
func TestRunRecordsChmod(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no /bin/sh available")
	}
	work := t.TempDir()
	backup := t.TempDir()
	allowTempDir(t, work)

	target := filepath.Join(work, "f")
	if err := os.WriteFile(target, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := Run(Options{
		Command: []string{"/bin/sh", "-c", "chmod 0755 " + target},
		WorkDir: work,
	}, backup)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	f, ok := findFile(res.Files, target)
	if !ok {
		t.Fatalf("no entry for chmodded file %s", target)
	}
	if f.Op != manifest.Modified {
		t.Errorf("Op = %q, want Modified", f.Op)
	}
	if f.PreMode == "" {
		t.Errorf("PreMode empty; chmod path didn't capture pre-image metadata")
	}
}

// TestRunTracksSynchronousSetsidChild is a regression against the
// "detach at setsid" approach: a synchronous child in a new session
// (setsid --wait) must remain fully traced. It used to be detached at
// the setsid syscall, losing every file it created and being listed as
// a still-running daemon.
func TestRunTracksSynchronousSetsidChild(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no /bin/sh available")
	}
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("setsid not available")
	}
	work := t.TempDir()
	backup := t.TempDir()
	allowTempDir(t, work)

	childFile := filepath.Join(work, "from-child")
	script := "setsid --wait /bin/sh -c 'echo tracked > " + childFile + "'\n"

	res, err := Run(Options{
		Command: []string{"/bin/sh", "-c", script},
		WorkDir: work,
	}, backup)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitErr != nil {
		t.Fatalf("ExitErr = %v, want nil", res.ExitErr)
	}
	if res.TrackingIncomplete {
		t.Fatal("TrackingIncomplete = true, want false: setsid --wait is synchronous and was fully traced")
	}
	if len(res.SpawnedDaemons) != 0 {
		t.Fatalf("SpawnedDaemons = %+v, want none for a synchronous setsid --wait child", res.SpawnedDaemons)
	}
	if f, ok := findFile(res.Files, childFile); !ok {
		t.Fatalf("file %s created after setsid was not tracked; files=%+v", childFile, res.Files)
	} else if f.Op != manifest.Created {
		t.Errorf("%s Op = %q, want Created", childFile, f.Op)
	}
}

// TestRunDaemonOutlivingRootMarksIncomplete covers the root-exits-first
// path. The install must return promptly without waiting for a long-lived
// setsid child, mark tracking incomplete, record the child with a kernel
// start time, and leave the detached process actually running (not in
// job-control stop state from our cleanup SIGSTOP).
func TestRunDaemonOutlivingRootMarksIncomplete(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no /bin/sh available")
	}
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("setsid not available")
	}
	work := t.TempDir()
	backup := t.TempDir()
	allowTempDir(t, work)

	pidfile := filepath.Join(work, "daemon.pid")
	late := filepath.Join(work, "late-file")
	script := "setsid /bin/sh -c 'echo $$ > " + pidfile + "; sleep 0.4; echo done > " + late + "' >/dev/null 2>&1 &\n" +
		"exit 0\n"

	start := time.Now()
	res, err := Run(Options{
		Command: []string{"/bin/sh", "-c", script},
		WorkDir: work,
	}, backup)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	t.Cleanup(func() {
		for _, d := range res.SpawnedDaemons {
			_ = exec.Command("kill", "-9", strconv.Itoa(d.PID)).Run()
		}
		if b, _ := os.ReadFile(pidfile); len(b) > 0 {
			_ = exec.Command("kill", "-9", strings.TrimSpace(string(b))).Run()
		}
	})

	if elapsed > 5*time.Second {
		t.Fatalf("Run hung for %v waiting on a daemon; root exit should return promptly", elapsed)
	}
	if res.ExitErr != nil {
		t.Errorf("ExitErr = %v, want nil (root exited 0)", res.ExitErr)
	}
	if !res.TrackingIncomplete {
		t.Error("TrackingIncomplete = false, want true when root exits with a live child")
	}
	if len(res.SpawnedDaemons) == 0 {
		t.Fatal("SpawnedDaemons empty; live child at root exit was not recorded")
	}
	for _, d := range res.SpawnedDaemons {
		if d.StartTime == 0 {
			t.Errorf("daemon pid=%d has no start time; liveness cannot be checked safely", d.PID)
		}
	}

	// If cleanup left the tracee in a group-stop, this file never appears.
	deadline := time.Now().Add(4 * time.Second)
	for {
		if _, err := os.Stat(late); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("detached child did not continue running: %s was never created", late)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestRunTimeoutKillsBackgroundedChild covers the kill-all-on-
// timeout path for a child that does NOT setsid — a plain
// backgrounded shell job that'd otherwise outlive the script.
// Regression against "kill only the original pgid misses detached
// tracees" (the setsid case is covered above; this one is the
// non-setsid daemon that's still a ptrace tracee at timeout).
func TestRunTimeoutKillsBackgroundedChild(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no /bin/sh available")
	}
	work := t.TempDir()
	backup := t.TempDir()
	allowTempDir(t, work)

	pidfile := filepath.Join(work, "child.pid")
	script := "(echo $$ > " + pidfile + "; sleep 60) &\n" +
		"sleep 0.2\n" +
		"wait\n"

	start := time.Now()
	res, err := Run(Options{
		Command: []string{"/bin/sh", "-c", script},
		WorkDir: work,
		Timeout: 2 * time.Second,
	}, backup)
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if elapsed > 10*time.Second {
		t.Fatalf("Run hung — took %v (timeout was 2s)", elapsed)
	}
	if res.ExitErr == nil || !strings.Contains(res.ExitErr.Error(), "timed out") {
		t.Errorf("ExitErr = %v, want a timeout error", res.ExitErr)
	}
	time.Sleep(200 * time.Millisecond)
	if pid, _ := os.ReadFile(pidfile); len(pid) > 0 {
		pidStr := strings.TrimSpace(string(pid))
		if err := exec.Command("kill", "-0", pidStr).Run(); err == nil {
			_ = exec.Command("kill", "-9", pidStr).Run()
			t.Errorf("backgrounded child pid %s survived the timeout", pidStr)
		}
	}
}

// TestRunCtxCancelKillsEverything mirrors the timeout test but drives
// termination through opts.Ctx cancellation (how fure forwards SIGINT
// from the outer process). Same expectation: the Run must return
// promptly and the tracee tree must be dead.
func TestRunCtxCancelKillsEverything(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no /bin/sh available")
	}
	work := t.TempDir()
	backup := t.TempDir()
	allowTempDir(t, work)

	ctx, cancel := context.WithCancel(context.Background())
	// Cancel in 500ms while the install sleeps forever.
	go func() {
		time.Sleep(500 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	res, err := Run(Options{
		Command: []string{"/bin/sh", "-c", "sleep 60"},
		WorkDir: work,
		Ctx:     ctx,
	}, backup)
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if elapsed > 10*time.Second {
		t.Fatalf("Run hung after ctx cancel — took %v", elapsed)
	}
	if res.ExitErr == nil || !strings.Contains(res.ExitErr.Error(), "interrupted") {
		t.Errorf("ExitErr = %v, want an interruption error", res.ExitErr)
	}
}
