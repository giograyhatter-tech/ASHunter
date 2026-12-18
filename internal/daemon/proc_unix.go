//go:build !windows

package daemon

import (
	"os/exec"
	"syscall"
)

// newGroup puts the command in its own process group, so nmap and the
// proxychains wrapper are stopped together.
func newGroup(c *exec.Cmd) { c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }

func signalGroup(c *exec.Cmd, kill bool) {
	if c.Process == nil {
		return
	}
	sig := syscall.SIGINT
	if kill {
		sig = syscall.SIGKILL
	}
	syscall.Kill(-c.Process.Pid, sig)
}
