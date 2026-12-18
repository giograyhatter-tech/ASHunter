//go:build !windows

package shell

import "syscall"

// detachAttr starts the service in its own session so it survives the console.
func detachAttr() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setsid: true} }
