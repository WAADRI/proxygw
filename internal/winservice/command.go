// Package winservice implements the native Windows Service Control Manager
// integration for the proxygw binaries. It intentionally has no dependency on
// NSSM, WinSW or sc.exe: the executable implements the service protocol itself
// and the same executable installs, starts, stops, restarts and removes the
// service through the SCM APIs.
package winservice

import (
	"path/filepath"
	"strings"
)

// Commands accepted as the first non-flag argument (or after "service").
var commands = map[string]bool{
	"install":   true,
	"uninstall": true,
	"start":     true,
	"stop":      true,
	"restart":   true,
	"status":    true,
}

// DefaultName returns the default SCM service name for a binary role.
func DefaultName(role string) string {
	if role == "server" {
		return "proxygw-server"
	}
	return "proxygw-client"
}

// DefaultLogPath returns the default service log path next to configPath.
func DefaultLogPath(role, configPath string) string {
	return filepath.Join(filepath.Dir(configPath), DefaultName(role)+".log")
}

// Command returns the service command in args, or "" for normal program
// execution. Both "proxygw-client install" and "proxygw-client service install"
// are accepted.
func Command(args []string) string {
	if len(args) == 0 {
		return ""
	}
	cmd := strings.ToLower(strings.TrimSpace(args[0]))
	if cmd == "service" {
		if len(args) < 2 {
			return ""
		}
		cmd = strings.ToLower(strings.TrimSpace(args[1]))
	}
	if commands[cmd] {
		return cmd
	}
	return ""
}

// commandArgs returns the service command and its flags from args, stripping an
// optional "service" prefix and the command itself.
func commandArgs(args []string) (string, []string) {
	if len(args) == 0 {
		return "", nil
	}
	if strings.EqualFold(strings.TrimSpace(args[0]), "service") {
		if len(args) < 2 {
			return "", nil
		}
		return strings.ToLower(strings.TrimSpace(args[1])), args[2:]
	}
	return strings.ToLower(strings.TrimSpace(args[0])), args[1:]
}
