//go:build windows

package server

// auditOpenFlags: Windows has no O_NOFOLLOW; ACLs govern there.
const auditOpenFlags = 0
