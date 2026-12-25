//go:build !linux

package pack

// Available is the non-Linux fail-closed stub: the registry data is
// platform-independent (schemas and annotations), but the pack must
// never be enabled or dispatched off Linux.
func Available() bool { return false }
