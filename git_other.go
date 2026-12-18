//go:build !unix

package ghkit

import "os/exec"

// inProcessGroup leaves c as it is: outside Unix, the context kills git
// alone, and gitWaitDelay bounds the wait for its children.
func inProcessGroup(*exec.Cmd) {}
