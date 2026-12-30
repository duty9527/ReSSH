//go:build !windows && no_gomux

package main

import (
	"errors"

	"ssh-continue/internal/core"
	"ssh-continue/internal/sshcfg"
)

func newGomuxBackend(_ string, _ *sshcfg.Loader) (core.Backend, func(), error) {
	return nil, nil, errors.New("gomux backend is disabled in this build (use openssh on macOS/Linux)")
}
