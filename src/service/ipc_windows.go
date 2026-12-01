//go:build windows

package main

import (
	"context"
	"time"

	"github.com/vital/snc/ipc"
)

type ControlRequest = ipc.ControlRequest
type PoolRuntimeStatus = ipc.PoolRuntimeStatus
type ControlResponse = ipc.ControlResponse

func ServeControlPipe(ctx context.Context, handler func(ControlRequest) ControlResponse) error {
	return ipc.ServeControlPipe(ctx, handler)
}

func SendControlCommand(req ControlRequest, timeout time.Duration) (*ControlResponse, error) {
	return ipc.SendControlCommand(req, timeout)
}
