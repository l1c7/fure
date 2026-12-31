package util

import (
	"os"
	"os/exec"
	"testing"
)

// TestProcessAliveUsesStartTime guards PID-reuse safety: a recorded
// process is alive only when both pid and the kernel start time match.
func TestProcessAliveUsesStartTime(t *testing.T) {
	pid := os.Getpid()
	start := ProcStartTime(pid)
	if start == 0 {
		t.Fatal("ProcStartTime(self) = 0")
	}
	if !ProcessAlive(pid, start) {
		t.Fatal("ProcessAlive(self, current start) = false, want true")
	}
	if ProcessAlive(pid, start+1) {
		t.Fatal("ProcessAlive(self, wrong start time) = true; PID reuse would be misreported as alive")
	}
	if ProcessAlive(pid, 0) {
		t.Fatal("ProcessAlive with start time 0 = true; unknown liveness must not be reported as alive")
	}
}

func TestProcessAliveFalseAfterExit(t *testing.T) {
	if _, err := exec.LookPath("sleep"); err != nil {
		t.Skip("sleep not available")
	}
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	start := ProcStartTime(pid)
	if start == 0 {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal("ProcStartTime(child) = 0")
	}
	if !ProcessAlive(pid, start) {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal("ProcessAlive(child, start) = false while child is running")
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	if ProcessAlive(pid, start) {
		t.Fatal("ProcessAlive = true after child exited")
	}
}
