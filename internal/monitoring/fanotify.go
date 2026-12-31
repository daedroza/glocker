package monitoring

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"glocker/internal/config"
	"glocker/internal/reports"
	"glocker/internal/state"
)

const (
	fanotifyMetaSize       = 24
	fanotifyBufSize        = 4096
	fanotifyDenyChanCap    = 64
	fanotifyReconcileEvery = 5 * time.Second
	execDenyDedupeWindow   = 2 * time.Second
)

// forbiddenTarget is a normalized snapshot entry read lock-free by the
// fanotify permission event loop.
type forbiddenTarget struct {
	lower string
	orig  string
}

type execDenyEvent struct {
	program string
	path    string
	pid     int32
}

var (
	forbiddenTargets atomic.Pointer[[]forbiddenTarget]
	execBlockerWake  = make(chan struct{}, 1)
)

// markableFSTypes lists local filesystems whose binaries can be intercepted
// with FAN_OPEN_EXEC_PERM. Network, FUSE, and virtual filesystems are excluded
// to avoid stalling execve() on remote or userspace-backed I/O.
var markableFSTypes = map[string]bool{
	"ext2":     true,
	"ext3":     true,
	"ext4":     true,
	"btrfs":    true,
	"xfs":      true,
	"f2fs":     true,
	"zfs":      true,
	"jfs":      true,
	"reiserfs": true,
	"squashfs": true,
	"vfat":     true,
	"exfat":    true,
	"ntfs":     true,
	"ntfs3":    true,
	"overlay":  true,
	"tmpfs":    true,
}

// NotifyExecBlocker wakes RunExecBlocker to re-evaluate whether the fanotify
// watcher should be active and to refresh its lock-free target snapshot.
func NotifyExecBlocker() {
	select {
	case execBlockerWake <- struct{}{}:
	default:
	}
}

// syncForbiddenTargets copies cfg.Programs.List under ProgramsMu and publishes
// a fresh immutable snapshot for lock-free reads from the fanotify loop.
func syncForbiddenTargets(cfg *config.Config) int {
	state.ProgramsMu.RLock()
	raw := make([]config.ForbiddenProgram, len(cfg.Programs.List))
	copy(raw, cfg.Programs.List)
	state.ProgramsMu.RUnlock()

	targets := make([]forbiddenTarget, 0, len(raw))
	for _, p := range raw {
		orig := strings.TrimSpace(p.Name)
		if orig == "" {
			continue
		}
		targets = append(targets, forbiddenTarget{
			lower: strings.ToLower(orig),
			orig:  orig,
		})
	}
	forbiddenTargets.Store(&targets)
	return len(targets)
}

// RunExecBlocker manages the lifecycle of the fanotify FAN_OPEN_EXEC_PERM
// watcher. The watcher is active only while focus.programs is enabled, focus
// mode is active, and at least one forbidden program is configured. If fanotify
// cannot be initialized on the host, it logs a warning and leaves the polling
// MonitorForbiddenPrograms loop as the fallback.
func RunExecBlocker(ctx context.Context, cfg *config.Config) {
	ticker := time.NewTicker(fanotifyReconcileEvery)
	defer ticker.Stop()

	var watcher *fanotifyWatcher
	var lastStartErr string
	stopWatcher := func() {
		if watcher != nil {
			watcher.stop()
			watcher = nil
		}
	}
	defer stopWatcher()

	reconcile := func() {
		count := syncForbiddenTargets(cfg)
		wantActive := cfg.Focus.Programs && state.FocusActiveAt(time.Now()) && count > 0
		if wantActive && watcher == nil {
			w, err := startFanotifyWatcher(cfg)
			if err != nil {
				msg := err.Error()
				if msg != lastStartErr {
					log.Printf("Warning: fanotify exec blocker unavailable (falling back to process polling): %v", err)
					lastStartErr = msg
				}
				return
			}
			lastStartErr = ""
			watcher = w
			log.Printf("fanotify exec blocker active (%d forbidden program rule(s))", count)
		} else if !wantActive && watcher != nil {
			stopWatcher()
			log.Println("fanotify exec blocker stopped")
		}
	}

	reconcile()

	for {
		select {
		case <-ctx.Done():
			return
		case <-execBlockerWake:
			reconcile()
		case <-ticker.C:
			reconcile()
		}
	}
}

type fanotifyWatcher struct {
	stopWrite int
	denyCh    chan execDenyEvent
	loopDone  sync.WaitGroup
	logDone   sync.WaitGroup
}

func (w *fanotifyWatcher) stop() {
	if w.stopWrite >= 0 {
		var b [1]byte
		_, _ = unix.Write(w.stopWrite, b[:])
		_ = unix.Close(w.stopWrite)
		w.stopWrite = -1
	}
	w.loopDone.Wait()
	close(w.denyCh)
	w.logDone.Wait()
}

func startFanotifyWatcher(cfg *config.Config) (*fanotifyWatcher, error) {
	mounts, err := discoverMarkableMounts()
	if err != nil {
		return nil, fmt.Errorf("discover mounts: %w", err)
	}
	if len(mounts) == 0 {
		return nil, errors.New("no markable local filesystems found")
	}

	fanFd, err := unix.FanotifyInit(
		unix.FAN_CLOEXEC|unix.FAN_CLASS_CONTENT|unix.FAN_NONBLOCK,
		unix.O_RDONLY|unix.O_LARGEFILE|unix.O_CLOEXEC,
	)
	if err != nil {
		return nil, fmt.Errorf("fanotify_init: %w", err)
	}

	marked := 0
	for _, mp := range mounts {
		if err := unix.FanotifyMark(
			fanFd,
			unix.FAN_MARK_ADD|unix.FAN_MARK_FILESYSTEM,
			unix.FAN_OPEN_EXEC_PERM,
			unix.AT_FDCWD,
			mp,
		); err != nil {
			slog.Debug("fanotify_mark skipped mount", "mount", mp, "err", err)
			continue
		}
		marked++
	}
	if marked == 0 {
		_ = unix.Close(fanFd)
		return nil, errors.New("fanotify_mark failed for all discovered mounts")
	}

	var pipeFds [2]int
	if err := unix.Pipe2(pipeFds[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		_ = unix.Close(fanFd)
		return nil, fmt.Errorf("pipe2: %w", err)
	}

	w := &fanotifyWatcher{
		stopWrite: pipeFds[1],
		denyCh:    make(chan execDenyEvent, fanotifyDenyChanCap),
	}

	w.logDone.Add(1)
	go func() {
		defer w.logDone.Done()
		runExecDenyLogger(cfg, w.denyCh)
	}()

	w.loopDone.Add(1)
	go func() {
		defer w.loopDone.Done()
		defer func() {
			_ = unix.Close(pipeFds[0])
			_ = unix.Close(fanFd)
		}()
		runFanotifyLoop(fanFd, pipeFds[0], w.denyCh)
	}()

	return w, nil
}

func runFanotifyLoop(fanFd, stopRead int, denyCh chan<- execDenyEvent) {
	pollFds := []unix.PollFd{
		{Fd: int32(fanFd), Events: unix.POLLIN},
		{Fd: int32(stopRead), Events: unix.POLLIN},
	}
	buf := make([]byte, fanotifyBufSize)
	selfPID := os.Getpid()
	ops := fanotifyOps{
		readlink: func(fd int32) (string, error) {
			return os.Readlink("/proc/self/fd/" + strconv.Itoa(int(fd)))
		},
		respond: func(fd int32, response uint32) {
			writeFanotifyResponse(fanFd, fd, response)
		},
		closeFd: func(fd int32) {
			_ = unix.Close(int(fd))
		},
		onDeny: func(ev execDenyEvent) {
			select {
			case denyCh <- ev:
			default:
			}
		},
	}

	for {
		_, err := unix.Poll(pollFds, -1)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			slog.Debug("fanotify poll error", "err", err)
			return
		}
		if pollFds[1].Revents&(unix.POLLIN|unix.POLLHUP|unix.POLLERR) != 0 {
			return
		}
		if pollFds[0].Revents&unix.POLLIN == 0 {
			continue
		}
		for {
			n, err := unix.Read(fanFd, buf)
			if err != nil {
				if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
					break
				}
				if errors.Is(err, unix.EINTR) {
					continue
				}
				slog.Debug("fanotify read error", "err", err)
				return
			}
			if n <= 0 {
				break
			}
			var targets []forbiddenTarget
			if ptr := forbiddenTargets.Load(); ptr != nil {
				targets = *ptr
			}
			processFanotifyBuffer(buf[:n], selfPID, targets, ops)
		}
	}
}

func writeFanotifyResponse(fanFd int, eventFd int32, response uint32) {
	var respBuf [8]byte
	binary.NativeEndian.PutUint32(respBuf[0:4], uint32(eventFd))
	binary.NativeEndian.PutUint32(respBuf[4:8], response)
	for {
		_, err := unix.Write(fanFd, respBuf[:])
		if err == nil || !errors.Is(err, unix.EINTR) {
			return
		}
	}
}

type fanotifyOps struct {
	readlink func(fd int32) (string, error)
	respond  func(fd int32, response uint32)
	closeFd  func(fd int32)
	onDeny   func(ev execDenyEvent)
}

// processFanotifyBuffer decodes fanotify_event_metadata records without unsafe,
// responds immediately with FAN_ALLOW or FAN_DENY, closes the event fd, and
// only afterwards notifies onDeny.
func processFanotifyBuffer(data []byte, selfPID int, targets []forbiddenTarget, ops fanotifyOps) {
	for offset := 0; offset+fanotifyMetaSize <= len(data); {
		eventLen := int(binary.NativeEndian.Uint32(data[offset : offset+4]))
		if eventLen < fanotifyMetaSize || offset+eventLen > len(data) {
			return
		}
		vers := data[offset+4]
		mask := binary.NativeEndian.Uint64(data[offset+8 : offset+16])
		fd := int32(binary.NativeEndian.Uint32(data[offset+16 : offset+20]))
		pid := int32(binary.NativeEndian.Uint32(data[offset+20 : offset+24]))
		offset += eventLen

		if vers != unix.FANOTIFY_METADATA_VERSION {
			if fd != unix.FAN_NOFD {
				ops.closeFd(fd)
			}
			return
		}
		if fd == unix.FAN_NOFD {
			continue
		}

		decision := uint32(unix.FAN_ALLOW)
		var denyEv execDenyEvent
		denied := false
		if len(targets) > 0 && int(pid) != selfPID && pid != 1 {
			if targetPath, err := ops.readlink(fd); err == nil {
				if prog, ok := matchForbiddenBinary(targetPath, targets); ok {
					decision = unix.FAN_DENY
					denied = true
					denyEv = execDenyEvent{
						program: prog,
						path:    targetPath,
						pid:     pid,
					}
				}
			}
		}

		if mask&unix.FAN_OPEN_EXEC_PERM != 0 {
			ops.respond(fd, decision)
		}
		ops.closeFd(fd)

		if denied && ops.onDeny != nil {
			ops.onDeny(denyEv)
		}
	}
}

// matchForbiddenBinary matches the basename of targetPath (with any trailing
// " (deleted)" stripped) against targets, always skipping empty names,
// "glocker", and anything containing "systemd" or "kernel".
func matchForbiddenBinary(targetPath string, targets []forbiddenTarget) (string, bool) {
	cleaned := strings.TrimSuffix(targetPath, " (deleted)")
	base := strings.ToLower(filepath.Base(cleaned))
	if base == "" || base == "." || base == "/" {
		return "", false
	}
	if base == "glocker" || strings.Contains(base, "systemd") || strings.Contains(base, "kernel") {
		return "", false
	}
	for _, t := range targets {
		if strings.Contains(base, t.lower) {
			return t.orig, true
		}
	}
	return "", false
}

func discoverMarkableMounts() ([]string, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseMountInfo(f), nil
}

// parseMountInfo returns one mount point per unique major:minor superblock
// whose filesystem type is in markableFSTypes.
func parseMountInfo(r io.Reader) []string {
	seen := make(map[string]bool)
	var mounts []string
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := scanner.Text()
		leftRaw, rightRaw, ok := strings.Cut(line, " - ")
		if !ok {
			continue
		}
		left := strings.Fields(leftRaw)
		right := strings.Fields(rightRaw)
		if len(left) < 5 || len(right) < 1 {
			continue
		}
		fsType := right[0]
		if !markableFSTypes[fsType] {
			continue
		}
		dev := left[2]
		if seen[dev] {
			continue
		}
		seen[dev] = true
		mounts = append(mounts, unescapeMountPath(left[4]))
	}
	return mounts
}

func unescapeMountPath(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	r := strings.NewReplacer(
		`\040`, " ",
		`\011`, "\t",
		`\012`, "\n",
		`\134`, `\`,
	)
	return r.Replace(s)
}

type execDenyDeduper struct {
	window time.Duration
	last   map[string]time.Time
}

func newExecDenyDeduper(window time.Duration) *execDenyDeduper {
	return &execDenyDeduper{
		window: window,
		last:   make(map[string]time.Time),
	}
}

func (d *execDenyDeduper) allow(program string, now time.Time) bool {
	if prev, ok := d.last[program]; ok && now.Sub(prev) < d.window {
		return false
	}
	d.last[program] = now
	return true
}

func runExecDenyLogger(cfg *config.Config, denyCh <-chan execDenyEvent) {
	deduper := newExecDenyDeduper(execDenyDedupeWindow)
	for ev := range denyCh {
		now := time.Now()
		if !deduper.allow(ev.program, now) {
			continue
		}
		log.Printf("BLOCKED PROGRAM LAUNCH: %s (path: %s, PID: %d)", ev.program, ev.path, ev.pid)
		if cfg.Focus.ViolationTracking && state.FocusActiveAt(now) {
			RecordViolation(cfg, "forbidden_program", ev.program, fmt.Sprintf("Blocked launch of %s", ev.path))
		}
		if err := reports.AppendViolation(cfg.Content.Monitoring.LogFile, reports.ReportTypeForbiddenProgram, ev.program, ev.program, ev.program); err != nil {
			slog.Warn("failed to log blocked program launch to reports", "program", ev.program, "err", err)
		}
	}
}
