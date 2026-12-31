package sysobs

import (
	"os"
	"reflect"
	"sort"
	"testing"

	"github.com/l1c7/fure/internal/manifest"
)

// TestDiffFindsOnlyNewEntries is a pure test of the Diff function —
// no /proc reads, so it runs anywhere. Covers the invariant Diff is
// supposed to hold: the output lists every post-install entry that
// wasn't in the pre-install snapshot, and nothing else.
func TestDiffFindsOnlyNewEntries(t *testing.T) {
	l1 := manifest.Listener{Proto: "tcp", Addr: "0.0.0.0", Port: 22}
	l2 := manifest.Listener{Proto: "tcp", Addr: "127.0.0.1", Port: 6379}
	l3 := manifest.Listener{Proto: "udp", Addr: "0.0.0.0", Port: 53}

	pre := Snapshot{
		Listeners: map[string]manifest.Listener{"tcp|0.0.0.0|22": l1},
		Modules:   map[string]bool{"ext4": true, "btrfs": true},
		Users:     map[string]bool{"root": true, "alice": true},
		Groups:    map[string]bool{"root": true, "sudo": true},
	}
	post := Snapshot{
		Listeners: map[string]manifest.Listener{
			"tcp|0.0.0.0|22":      l1,
			"tcp|127.0.0.1|6379":  l2, // NEW
			"udp|0.0.0.0|53":      l3, // NEW
		},
		Modules: map[string]bool{"ext4": true, "btrfs": true, "nvidia": true}, // nvidia new
		Users:   map[string]bool{"root": true, "alice": true, "redis": true},  // redis new
		Groups:  map[string]bool{"root": true, "sudo": true, "docker": true}, // docker new
	}
	listeners, modules, users, groups := Diff(pre, post)

	gotProtoPort := func(ls []manifest.Listener) []string {
		var out []string
		for _, l := range ls {
			out = append(out, l.Proto+":"+itoa(l.Port))
		}
		sort.Strings(out)
		return out
	}
	wantListeners := []string{"tcp:6379", "udp:53"}
	if got := gotProtoPort(listeners); !reflect.DeepEqual(got, wantListeners) {
		t.Errorf("listeners = %v, want %v", got, wantListeners)
	}
	if !reflect.DeepEqual(modules, []string{"nvidia"}) {
		t.Errorf("modules = %v, want [nvidia]", modules)
	}
	if !reflect.DeepEqual(users, []string{"redis"}) {
		t.Errorf("users = %v, want [redis]", users)
	}
	if !reflect.DeepEqual(groups, []string{"docker"}) {
		t.Errorf("groups = %v, want [docker]", groups)
	}
}

// TestDiffEmpty confirms a diff against itself is empty — regression
// against a sort/slice bug that produced spurious entries.
func TestDiffEmpty(t *testing.T) {
	s := Snapshot{
		Listeners: map[string]manifest.Listener{
			"tcp|0.0.0.0|22": {Proto: "tcp", Addr: "0.0.0.0", Port: 22},
		},
		Modules: map[string]bool{"ext4": true},
		Users:   map[string]bool{"root": true},
		Groups:  map[string]bool{"root": true},
	}
	l, m, u, g := Diff(s, s)
	if len(l)+len(m)+len(u)+len(g) != 0 {
		t.Errorf("diff of a snapshot against itself should be empty; got l=%v m=%v u=%v g=%v",
			l, m, u, g)
	}
}

// TestTakeDoesntCrash exercises Take() against the real /proc on this
// machine. We can't assert content (varies per host) but we can
// assert the call returns a well-formed Snapshot with a non-empty PIDs
// map (there's always *something* running).
func TestTakeDoesntCrash(t *testing.T) {
	if _, err := os.Stat("/proc/self"); err != nil {
		t.Skip("no /proc on this system")
	}
	s := Take()
	if s.PIDs == nil {
		t.Fatal("PIDs map nil")
	}
	// Our own pid should be in the snapshot.
	if !s.PIDs[os.Getpid()] {
		t.Errorf("our own pid %d not in snapshot", os.Getpid())
	}
	if s.Listeners == nil || s.Modules == nil || s.Users == nil || s.Groups == nil {
		t.Error("one of the maps came back nil")
	}
}

// itoa avoids pulling in strconv just for a formatted assertion.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [10]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = '0' + byte(n%10)
		n /= 10
	}
	return string(buf[i:])
}
