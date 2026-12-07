//go:build !windows

package winservice

import (
	"context"
	"errors"
	"fmt"
	"os"
)

// IsService is always false outside Windows.
func IsService() bool { return false }

// RunService is unavailable outside Windows.
func RunService(string, func(context.Context) int) error {
	return errors.New("原生 Windows 服务仅支持 Windows")
}

// RunCommand reports that native Windows service management is unavailable.
func RunCommand(string, []string) int {
	fmt.Fprintln(os.Stderr, "原生 Windows 服务命令仅支持 Windows；Linux 请使用 systemd")
	return 1
}
