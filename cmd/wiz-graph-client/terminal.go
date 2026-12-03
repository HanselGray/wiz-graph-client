package main

import (
	"os"
	"syscall"
)

// isTerminal reports whether f is a terminal, with the tty ioctl (TCGETS on Linux, TIOCGETA on the BSDs and macOS) rather than
// the file mode.  The mode test this replaces, ModeCharDevice, is true for /dev/null, so a caller whose stdin and stderr were
// both /dev/null (cron, systemd, nohup) counted as attached to a terminal and `bridge ensure-login` started the device login
// instead of failing at once with AUTH_REQUIRED (the fix, design 3.5: an unattended caller never hangs).
//
// The ioctl is issued with a NULL argument.  The package may not import unsafe, so no termios buffer can be passed, and none
// is needed: a terminal's driver recognises the request and then fails to copy its answer out to address 0, which is EFAULT; every
// other kind of file (regular file, pipe, socket, /dev/null, /dev/zero) rejects the request first with ENOTTY, and a closed or
// invalid descriptor gives EBADF.  EFAULT is therefore the answer "yes, a terminal".  Nothing is written anywhere, and any other
// error, including no support on this platform, means "not a terminal", which is the safe answer (no interactive login).
func isTerminal(f *os.File) bool {
	if termGet == 0 || f == nil {
		return false
	}
	rc, err := f.SyscallConn()
	if err != nil {
		return false
	}
	var errno syscall.Errno
	if err := rc.Control(func(fd uintptr) {
		_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, fd, termGet, 0)
	}); err != nil {
		return false
	}
	return errno == 0 || errno == syscall.EFAULT
}
