package daemon

import "os/exec"

func newGroup(c *exec.Cmd) {}

func signalGroup(c *exec.Cmd, kill bool) {
	if c.Process != nil {
		c.Process.Kill()
	}
}
