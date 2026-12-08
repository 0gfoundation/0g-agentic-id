//go:build linux

package proxy

import (
	"net"

	"golang.org/x/sys/unix"

	"seal-verify/internal/servicehost"
)

// soPeerPidfd is SO_PEERPIDFD (Linux 6.5+; the same number on the
// architectures sealed runs on), not yet in x/sys.
const soPeerPidfd = 77

// peerPID is the PID of the process at the other end of a Unix socket
// connection (SO_PEERCRED), 0 when unknown.
func peerPID(c net.Conn) int {
	pid, _ := peerCred(c)
	return pid
}

// peerCred reads SO_PEERCRED and, where the kernel has it, a pidfd of the
// same process (SO_PEERPIDFD; -1 without one).
func peerCred(c net.Conn) (pid int, pidfd int) {
	pidfd = -1
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, -1
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, -1
	}
	_ = raw.Control(func(fd uintptr) {
		if cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); err == nil {
			pid = int(cred.Pid)
		}
		if n, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, soPeerPidfd); err == nil && n >= 0 {
			pidfd = n
		}
	})
	return pid, pidfd
}

// peerCaller identifies the process at the other end of c when the
// connection is accepted: its PID and that process's start time. With a
// pidfd, the start time is read while the pidfd shows the process alive, so
// a PID reused in between cannot be taken for it. ok is false when the peer
// cannot be identified.
func peerCaller(c net.Conn) (servicehost.SkillPluginCaller, bool) {
	pid, pidfd := peerCred(c)
	if pidfd >= 0 {
		defer unix.Close(pidfd)
	}
	if pid <= 0 {
		return servicehost.SkillPluginCaller{}, false
	}
	start, err := servicehost.ProcessStart(pid)
	if err != nil {
		return servicehost.SkillPluginCaller{}, false
	}
	if pidfd >= 0 && unix.PidfdSendSignal(pidfd, 0, nil, 0) != nil {
		return servicehost.SkillPluginCaller{}, false
	}
	return servicehost.SkillPluginCaller{PID: pid, Start: start}, true
}
