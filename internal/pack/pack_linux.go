//go:build linux

package pack

// Available reports whether the document pack may be enabled on this
// OS. The worker, openat2 roots and rootless-container deployment are
// Linux-only (plan m-06); config validation fails startup when the pack
// is enabled elsewhere.
func Available() bool { return true }
