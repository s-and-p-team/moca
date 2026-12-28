//go:build !linux && !darwin

package vmpool

import "errors"

// exchangeDirs needs an atomic exchange of two names, which this platform's build does not have: re-filtering a
// run with a store fails closed.
func exchangeDirs(string, string) error {
	return errors.New("filter: no atomic exchange of two directories on this platform")
}
