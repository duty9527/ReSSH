//go:build windows || !no_gomux

package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"ssh-continue/internal/backend/gomux"
	"ssh-continue/internal/core"
	"ssh-continue/internal/cred"
	"ssh-continue/internal/ipc"
	"ssh-continue/internal/sshcfg"
)

func newGomuxBackend(endpoint string, loader *sshcfg.Loader) (core.Backend, func(), error) {
	gm := gomux.NewBackend(gomux.Options{
		Endpoint:    strings.TrimSpace(endpoint),
		ResolveHost: loader.Resolve,
		GenerateTOTP: func(secret string) (string, error) {
			return cred.GenerateTOTP(secret, time.Now())
		},
		ServerInfo: ipc.ServerInfo{
			ProtocolVersion: ipc.ProtocolVersion,
			Version:         buildVersion,
			Commit:          buildCommit,
			BuildTime:       buildTime,
			Capabilities:    ipc.AllCapabilities(),
		},
	})
	srvCtx, srvCancel := context.WithCancel(context.Background())
	if err := gm.StartServer(srvCtx); err != nil {
		srvCancel()
		return nil, nil, fmt.Errorf("start gomux ipc server: %w", err)
	}
	cleanup := func() {
		srvCancel()
		_ = gm.StopServer()
	}
	return gm, cleanup, nil
}
