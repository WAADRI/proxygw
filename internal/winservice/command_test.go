package winservice

import (
	"path/filepath"
	"testing"
)

func TestCommand(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"install"}, "install"},
		{[]string{"service", "uninstall"}, "uninstall"},
		{[]string{"SERVICE", "RESTART"}, "restart"},
		{[]string{"status"}, "status"},
		{[]string{"-version"}, ""},
		{[]string{"-config", "x", "install"}, ""},
		{[]string{"service"}, ""},
		{nil, ""},
	}
	for _, tc := range cases {
		if got := Command(tc.args); got != tc.want {
			t.Fatalf("Command(%v) = %q, want %q", tc.args, got, tc.want)
		}
	}
}

func TestCommandArgs(t *testing.T) {
	cmd, args := commandArgs([]string{"service", "install", "-config", "x"})
	if cmd != "install" || len(args) != 2 || args[0] != "-config" {
		t.Fatalf("commandArgs = %q, %v", cmd, args)
	}
	cmd, args = commandArgs([]string{"stop", "-service-name", "x"})
	if cmd != "stop" || len(args) != 2 || args[1] != "x" {
		t.Fatalf("commandArgs = %q, %v", cmd, args)
	}
}

func TestDefaultLogPath(t *testing.T) {
	got := DefaultLogPath("client", filepath.Join("C:", "proxygw", "config.client.yaml"))
	want := filepath.Join("C:", "proxygw", "proxygw-client.log")
	if got != want {
		t.Fatalf("DefaultLogPath = %q, want %q", got, want)
	}
}
