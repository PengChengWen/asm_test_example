//go:build !windows

package main

import (
	"context"
	"errors"
	"os/exec"
)

func retryElevated(_ context.Context, _ *exec.Cmd, err error) (uint32, error) {
	return 0, err
}

func installedAgent() (string, error) {
	return "", errors.New("自动安装仅支持 Windows 终端")
}
