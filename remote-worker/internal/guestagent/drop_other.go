//go:build !linux

package guestagent

import "errors"

// dropPaths is Linux-only: the guest is a Linux VM. Elsewhere a drop is refused, so its command never runs on a
// workspace that still holds what the drop names.
func (a *Agent) dropPaths(patterns []string) error {
	if len(patterns) == 0 {
		return nil
	}
	if err := checkDrop(patterns); err != nil {
		return err
	}
	return errors.New("removing a path beneath the workspace needs Linux")
}
