//go:build windows

package shell

import "syscall"

func detachAttr() *syscall.SysProcAttr { return nil }
