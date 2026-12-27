//go:build !windows

package server

import "syscall"

// auditOpenFlags adds O_NOFOLLOW so opening the audit log can
// never follow a symlink planted after config validation.
const auditOpenFlags = syscall.O_NOFOLLOW
