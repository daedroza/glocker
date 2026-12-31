package monitoring

import (
	"encoding/binary"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestParseMountInfo(t *testing.T) {
	input := strings.Join([]string{
		`23 29 0:21 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw`,
		`24 29 0:22 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw`,
		`29 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw,errors=remount-ro`,
		`30 29 259:2 /var/lib /var/lib rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw`,
		`31 29 0:25 / /run rw,nosuid,nodev,noexec,relatime shared:5 - tmpfs tmpfs rw`,
		`32 29 0:26 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:9 - cgroup2 cgroup2 rw`,
		`33 29 7:5 / /snap/firefox/9322 ro,nodev,relatime shared:15 - squashfs /dev/loop5 ro`,
		`34 29 7:5 / /var/snap/firefox ro,nodev,relatime shared:15 - squashfs /dev/loop5 ro`,
		`35 29 0:42 / /run/user/1000/doc rw,nosuid,nodev,relatime shared:30 - fuse.portal portal rw`,
		`36 29 0:43 / /mnt/nas rw,relatime shared:31 - nfs4 server:/export rw`,
		`37 29 0:44 / /run/snapd/ns/firefox.mnt rw shared:32 - nsfs nsfs[mnt:[123]] rw`,
		`38 29 259:5 / /mnt/my\040games rw,relatime shared:33 - btrfs /dev/nvme0n1p5 rw`,
	}, "\n")

	got := parseMountInfo(strings.NewReader(input))
	want := []string{
		"/",
		"/run",
		"/snap/firefox/9322",
		"/mnt/my games",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseMountInfo() = %v, want %v", got, want)
	}
}

func TestMatchForbiddenBinary(t *testing.T) {
	targets := []forbiddenTarget{
		{lower: "firefox", orig: "firefox"},
		{lower: "steam", orig: "steam"},
	}
	tests := []struct {
		path string
		prog string
		ok   bool
	}{
		{"/usr/bin/firefox", "firefox", true},
		{"/snap/firefox/9322/usr/lib/firefox/firefox", "firefox", true},
		{"/usr/bin/steam (deleted)", "steam", true},
		{"/usr/bin/snap", "", false},
		{"/usr/local/bin/glocker", "", false},
		{"/usr/lib/systemd/systemd-udevd", "", false},
		{"/usr/bin/steam-kernel-helper", "", false},
		{"", "", false},
	}

	for _, tc := range tests {
		prog, ok := matchForbiddenBinary(tc.path, targets)
		if ok != tc.ok || prog != tc.prog {
			t.Errorf("matchForbiddenBinary(%q) = (%q, %v), want (%q, %v)", tc.path, prog, ok, tc.prog, tc.ok)
		}
	}
}

func TestExecDenyDeduper(t *testing.T) {
	d := newExecDenyDeduper(2 * time.Second)
	t0 := time.Unix(1000, 0)

	if !d.allow("firefox", t0) {
		t.Fatal("expected first event to pass")
	}
	if d.allow("firefox", t0.Add(500*time.Millisecond)) {
		t.Fatal("expected duplicate within window to be suppressed")
	}
	if !d.allow("steam", t0.Add(500*time.Millisecond)) {
		t.Fatal("expected different program to pass")
	}
	if !d.allow("firefox", t0.Add(2*time.Second)) {
		t.Fatal("expected event at window boundary to pass")
	}
}

func encodeFanotifyEvent(mask uint64, fd, pid int32) []byte {
	var b [fanotifyMetaSize]byte
	binary.NativeEndian.PutUint32(b[0:4], fanotifyMetaSize)
	b[4] = unix.FANOTIFY_METADATA_VERSION
	binary.NativeEndian.PutUint16(b[6:8], fanotifyMetaSize)
	binary.NativeEndian.PutUint64(b[8:16], mask)
	binary.NativeEndian.PutUint32(b[16:20], uint32(fd))
	binary.NativeEndian.PutUint32(b[20:24], uint32(pid))
	return b[:]
}

func TestProcessFanotifyBuffer(t *testing.T) {
	selfPID := int32(os.Getpid())
	targets := []forbiddenTarget{{lower: "firefox", orig: "firefox"}}

	var buf []byte
	buf = append(buf, encodeFanotifyEvent(unix.FAN_OPEN_EXEC_PERM, 10, selfPID)...)
	buf = append(buf, encodeFanotifyEvent(unix.FAN_OPEN_EXEC_PERM, 11, 1)...)
	buf = append(buf, encodeFanotifyEvent(unix.FAN_OPEN_EXEC_PERM, 12, 4242)...)
	buf = append(buf, encodeFanotifyEvent(unix.FAN_OPEN_EXEC_PERM, 13, 4243)...)
	buf = append(buf, encodeFanotifyEvent(unix.FAN_OPEN_EXEC_PERM, unix.FAN_NOFD, 4244)...)

	paths := map[int32]string{
		10: "/usr/bin/firefox",
		11: "/usr/bin/firefox",
		12: "/usr/bin/ls",
		13: "/snap/firefox/9322/usr/lib/firefox/firefox",
	}

	responses := make(map[int32]uint32)
	var closed []int32
	var denied []execDenyEvent

	ops := fanotifyOps{
		readlink: func(fd int32) (string, error) {
			return paths[fd], nil
		},
		respond: func(fd int32, response uint32) {
			responses[fd] = response
		},
		closeFd: func(fd int32) {
			closed = append(closed, fd)
		},
		onDeny: func(ev execDenyEvent) {
			if len(closed) == 0 || closed[len(closed)-1] != 13 {
				t.Errorf("onDeny called before event fd 13 was closed (closed=%v)", closed)
			}
			denied = append(denied, ev)
		},
	}

	processFanotifyBuffer(buf, int(selfPID), targets, ops)

	wantResp := map[int32]uint32{
		10: unix.FAN_ALLOW,
		11: unix.FAN_ALLOW,
		12: unix.FAN_ALLOW,
		13: unix.FAN_DENY,
	}
	if !reflect.DeepEqual(responses, wantResp) {
		t.Fatalf("responses = %v, want %v", responses, wantResp)
	}
	wantClosed := []int32{10, 11, 12, 13}
	if !reflect.DeepEqual(closed, wantClosed) {
		t.Fatalf("closed = %v, want %v", closed, wantClosed)
	}
	if len(denied) != 1 || denied[0].program != "firefox" || denied[0].pid != 4243 {
		t.Fatalf("denied = %+v, want single firefox denial for pid 4243", denied)
	}
}
