//go:build !unix

package guestagent

import "errors"

// applyFilter needs a file's owner and O_NOFOLLOW: the guest is Linux, and a host build elsewhere refuses.
func applyFilter(string, FilterSpec) (FilterResult, error) {
	return FilterResult{}, errors.New("filter: not supported on this platform")
}
