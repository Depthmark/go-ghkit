//go:build unix

package ghkit

import (
	"os/exec"
	"syscall"
)

// inProcessGroup runs c in a process group of its own and, when its
// context ends, kills the whole group: git's children, such as
// git-remote-https and a lazy fetch, hold the token in their environment
// and must not outlive the command.
func inProcessGroup(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.Cancel = func() error { return syscall.Kill(-c.Process.Pid, syscall.SIGKILL) }
}
