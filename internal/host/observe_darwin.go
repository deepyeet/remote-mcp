//go:build darwin

package host

import "errors"

func diskUsage() ([]map[string]any, error) {
	return nil, errors.New("disk usage reporting is implemented on Linux only")
}
