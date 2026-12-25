//go:build !linux

package docpack

import "errors"

// Open fails closed on non-Linux operating systems (plan m-06).
func Open(_ Config) (*Pack, error) {
	return nil, errors.New("docpack: document_pack is Linux-only")
}
