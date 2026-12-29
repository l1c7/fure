package parser

import (
	"testing"
)

func feedOne(t *testing.T, p *Parser, line string) []Event {
	t.Helper()
	return p.Feed(line, nil)
}

func TestOpenatCreateTrunc(t *testing.T) {
	p := New("/")
	evs := feedOne(t, p, `openat(AT_FDCWD, "/tmp/foo", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3`)
	if len(evs) != 1 || evs[0].Op != OpCreateTrunc || evs[0].Path != "/tmp/foo" {
		t.Fatalf("got %+v", evs)
	}
}

func TestOpenatCreateAppend(t *testing.T) {
	p := New("/")
	evs := feedOne(t, p, `openat(AT_FDCWD, "/home/me/.bashrc", O_WRONLY|O_CREAT|O_APPEND, 0666) = 3`)
	if len(evs) != 1 || evs[0].Op != OpCreateAppend {
		t.Fatalf("got %+v", evs)
	}
}

func TestOpenatWriteAppend(t *testing.T) {
	p := New("/")
	evs := feedOne(t, p, `[pid 1234] openat(AT_FDCWD, "/home/me/.bashrc", O_WRONLY|O_APPEND) = 4`)
	if len(evs) != 1 || evs[0].Op != OpWrite || evs[0].Path != "/home/me/.bashrc" || evs[0].PID != 1234 {
		t.Fatalf("got %+v", evs)
	}
}

func TestReadOnlyOpenIgnored(t *testing.T) {
	p := New("/")
	evs := feedOne(t, p, `[pid 1234] openat(AT_FDCWD, "/etc/passwd", O_RDONLY) = 5`)
	if len(evs) != 0 {
		t.Fatalf("want 0, got %+v", evs)
	}
}

func TestFailedCallIgnored(t *testing.T) {
	p := New("/")
	evs := feedOne(t, p, `[pid 1234] openat(AT_FDCWD, "/nope", O_WRONLY) = -1 EACCES (Permission denied)`)
	if len(evs) != 0 {
		t.Fatalf("want 0, got %+v", evs)
	}
}

func TestRenameat2BothSides(t *testing.T) {
	p := New("/")
	evs := feedOne(t, p, `1234  renameat2(AT_FDCWD, "/tmp/a", AT_FDCWD, "/tmp/b", 0) = 0`)
	if len(evs) != 2 {
		t.Fatalf("want 2, got %+v", evs)
	}
	if evs[0].Op != OpRenameSrc || evs[0].Path != "/tmp/a" {
		t.Fatalf("src wrong: %+v", evs[0])
	}
	if evs[1].Op != OpRenameDst || evs[1].Path != "/tmp/b" {
		t.Fatalf("dst wrong: %+v", evs[1])
	}
}

func TestMkdiratUnlinkat(t *testing.T) {
	p := New("/")
	evs := feedOne(t, p, `[pid 7] mkdirat(AT_FDCWD, "/opt/foo", 0755) = 0`)
	if len(evs) != 1 || evs[0].Op != OpMkdir || evs[0].Path != "/opt/foo" {
		t.Fatalf("mkdir: %+v", evs)
	}
	evs = feedOne(t, p, `[pid 7] unlinkat(AT_FDCWD, "/tmp/stale", 0) = 0`)
	if len(evs) != 1 || evs[0].Op != OpUnlink || evs[0].Path != "/tmp/stale" {
		t.Fatalf("unlink: %+v", evs)
	}
}

func TestChdirThenRelativeOpen(t *testing.T) {
	p := New("/")
	_ = feedOne(t, p, `[pid 1234] chdir("/tmp") = 0`)
	evs := feedOne(t, p, `[pid 1234] openat(AT_FDCWD, "rel.txt", O_WRONLY|O_CREAT, 0644) = 6`)
	if len(evs) != 1 || evs[0].Path != "/tmp/rel.txt" || evs[0].Op != OpCreateAppend {
		t.Fatalf("got %+v", evs)
	}
}

func TestSymlinkDst(t *testing.T) {
	p := New("/")
	evs := feedOne(t, p, `[pid 1234] symlink("/opt/foo/bin/foo", "/usr/local/bin/foo") = 0`)
	if len(evs) != 1 || evs[0].Op != OpLinkDst || evs[0].Path != "/usr/local/bin/foo" {
		t.Fatalf("got %+v", evs)
	}
}

func TestCloneInheritsCwd(t *testing.T) {
	p := New("/")
	_ = feedOne(t, p, `[pid 100] chdir("/opt") = 0`)
	_ = feedOne(t, p, `[pid 100] clone(child_stack=NULL, flags=CLONE_VM) = 200`)
	evs := feedOne(t, p, `[pid 200] openat(AT_FDCWD, "child.txt", O_WRONLY|O_CREAT, 0644) = 3`)
	if len(evs) != 1 || evs[0].Path != "/opt/child.txt" {
		t.Fatalf("got %+v", evs)
	}
}

func TestUnfinishedSkipped(t *testing.T) {
	p := New("/")
	evs := feedOne(t, p, `[pid 1234] openat(AT_FDCWD, "/tmp/foo", O_WRONLY <unfinished ...>`)
	if len(evs) != 0 {
		t.Fatalf("want 0, got %+v", evs)
	}
}
