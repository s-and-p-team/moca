//go:build !linux

package guestagent

import "errors"

// runView is Linux-only: the guest is a Linux VM. Elsewhere a scoped command is refused, never run unscoped.
func (a *Agent) runView(req Request, stdin []byte, w *frameWriter) (End, error) {
	return End{}, errors.New("guest-agent: scope: hiding a path needs Linux")
}

// restoreLeftScope has nothing to restore off Linux.
func (a *Agent) restoreLeftScope() error { return nil }
