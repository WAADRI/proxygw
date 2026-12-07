//go:build windows

package winservice

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const serviceStopTimeout = 45 * time.Second

// IsService reports whether the current process was started by the Windows
// Service Control Manager. It must be called before starting the normal
// console/update command paths.
func IsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

// RunService enters the SCM service protocol and invokes run until the service
// is stopped or run returns. The SCM service name must match the name used by
// install (the binary receives -service-name in its ImagePath arguments).
func RunService(name string, run func(context.Context) int) error {
	if strings.TrimSpace(name) == "" {
		return errors.New("Windows 服务名不能为空")
	}
	if run == nil {
		return errors.New("Windows 服务执行函数不能为空")
	}
	return svc.Run(name, &serviceHandler{run: run})
}

type serviceHandler struct {
	run func(context.Context) int
}

func (h *serviceHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() {
		code := 1
		defer func() {
			if r := recover(); r != nil {
				code = 1
			}
			done <- code
		}()
		code = h.run(ctx)
	}()

	running := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	status <- svc.Status{State: svc.StartPending}
	status <- running
	for {
		select {
		case code := <-done:
			return false, uint32(code)
		case req := <-requests:
			switch req.Cmd {
			case svc.Interrogate:
				status <- running
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case code := <-done:
					return false, uint32(code)
				case <-time.After(serviceStopTimeout):
					return false, 0
				}
			}
		}
	}
}

// RunCommand executes install/uninstall/start/stop/restart/status. args may be
// the os.Args[1:] slice, with or without a leading "service".
func RunCommand(role string, args []string) int {
	cmd, rest := commandArgs(args)
	switch cmd {
	case "install":
		return installCommand(role, rest)
	case "uninstall":
		return uninstallCommand(role, rest)
	case "start":
		return startCommand(role, rest)
	case "stop":
		return stopCommand(role, rest)
	case "restart":
		return restartCommand(role, rest)
	case "status":
		return statusCommand(role, rest)
	default:
		fmt.Fprintln(os.Stderr, "未知的 Windows 服务命令")
		return 2
	}
}

func installCommand(role string, args []string) int {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	configPath := fs.String("config", "config."+role+".yaml", "配置文件路径")
	logFile := fs.String("log-file", "", "服务日志文件（默认与配置文件同目录）")
	serviceName := fs.String("service-name", DefaultName(role), "Windows 服务名")
	displayName := fs.String("display-name", defaultDisplayName(role), "服务显示名")
	startMode := fs.String("start", "auto", "启动类型：auto/manual/disabled")
	account := fs.String("account", "", "服务账号，默认为 LocalSystem")
	password := fs.String("password", "", "服务账号密码（仅非 LocalSystem 账号需要）")
	noStart := fs.Bool("no-start", false, "安装后不立即启动")
	delayed := fs.Bool("delayed", false, "自动启动使用延迟启动")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	name := strings.TrimSpace(*serviceName)
	if name == "" {
		fmt.Fprintln(os.Stderr, "服务名不能为空")
		return 2
	}
	cfgPath, err := filepath.Abs(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "解析配置文件路径失败: %v\n", err)
		return 1
	}
	logPath := strings.TrimSpace(*logFile)
	if logPath == "" {
		logPath = DefaultLogPath(role, cfgPath)
	}
	if abs, err := filepath.Abs(logPath); err == nil {
		logPath = abs
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "创建日志目录失败: %v\n", err)
		return 1
	}
	if _, err := os.Stat(cfgPath); err != nil {
		fmt.Fprintf(os.Stderr, "警告：配置文件 %s 当前不可访问: %v\n", cfgPath, err)
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "定位当前二进制失败: %v\n", err)
		return 1
	}
	if abs, err := filepath.Abs(exe); err == nil {
		exe = abs
	}
	startType, err := parseStartType(*startMode)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	m, err := mgr.Connect()
	if err != nil {
		fmt.Fprintf(os.Stderr, "连接服务控制管理器失败: %v（请以管理员身份运行）\n", err)
		return 1
	}
	defer m.Disconnect()
	if existing, err := m.OpenService(name); err == nil {
		existing.Close()
		fmt.Fprintf(os.Stderr, "服务 %s 已存在；如需重装请先执行 uninstall\n", name)
		return 1
	}
	cfg := mgr.Config{
		DisplayName:      strings.TrimSpace(*displayName),
		Description:      "proxygw " + role + " 服务（原生 Windows Service，不依赖 NSSM）",
		StartType:        startType,
		ErrorControl:     mgr.ErrorNormal,
		ServiceStartName: strings.TrimSpace(*account),
		Password:         *password,
		DelayedAutoStart: *delayed,
	}
	s, err := m.CreateService(name, exe, cfg,
		"-config", cfgPath,
		"-log-file", logPath,
		"-service-name", name,
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "创建服务失败: %v（请以管理员身份运行）\n", err)
		return 1
	}
	defer s.Close()
	applyRecovery(s)
	fmt.Printf("已安装服务 %s\n", name)
	fmt.Printf("  二进制: %s\n", exe)
	fmt.Printf("  配置:   %s\n", cfgPath)
	fmt.Printf("  日志:   %s\n", logPath)
	if startType == mgr.StartDisabled {
		fmt.Println("启动类型为 disabled，未自动启动；改为 auto/manual 后再 start。")
		return 0
	}
	if *noStart {
		fmt.Printf("已跳过启动；执行: %s start -service-name %s\n", exe, name)
		return 0
	}
	if err := startService(s); err != nil {
		fmt.Fprintf(os.Stderr, "服务已安装但启动失败: %v\n", err)
		return 1
	}
	fmt.Printf("服务 %s 已启动\n", name)
	return 0
}

func uninstallCommand(role string, args []string) int {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	serviceName := fs.String("service-name", DefaultName(role), "Windows 服务名")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	name := strings.TrimSpace(*serviceName)
	m, err := mgr.Connect()
	if err != nil {
		fmt.Fprintf(os.Stderr, "连接服务控制管理器失败: %v（请以管理员身份运行）\n", err)
		return 1
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			fmt.Printf("服务 %s 不存在\n", name)
			return 0
		}
		fmt.Fprintf(os.Stderr, "打开服务 %s 失败: %v\n", name, err)
		return 1
	}
	defer s.Close()
	if st, err := s.Query(); err == nil && st.State != svc.Stopped {
		if err := stopService(s); err != nil {
			fmt.Fprintf(os.Stderr, "停止服务失败: %v\n", err)
			return 1
		}
	}
	if err := s.Delete(); err != nil {
		fmt.Fprintf(os.Stderr, "删除服务失败: %v\n", err)
		return 1
	}
	fmt.Printf("已卸载服务 %s（配置、状态和日志文件未删除）\n", name)
	return 0
}

func startCommand(role string, args []string) int {
	name, code := serviceNameFlag("start", role, args)
	if code != 0 {
		return code
	}
	m, s, code := openService(name)
	if code != 0 {
		return code
	}
	defer m.Disconnect()
	defer s.Close()
	if st, err := s.Query(); err == nil && st.State == svc.Running {
		fmt.Printf("服务 %s 已在运行（PID %d）\n", name, st.ProcessId)
		return 0
	}
	if err := startService(s); err != nil {
		fmt.Fprintf(os.Stderr, "启动服务 %s 失败: %v\n", name, err)
		return 1
	}
	fmt.Printf("服务 %s 已启动\n", name)
	return 0
}

func stopCommand(role string, args []string) int {
	name, code := serviceNameFlag("stop", role, args)
	if code != 0 {
		return code
	}
	m, s, code := openService(name)
	if code != 0 {
		return code
	}
	defer m.Disconnect()
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		fmt.Fprintf(os.Stderr, "查询服务 %s 失败: %v\n", name, err)
		return 1
	}
	if st.State == svc.Stopped {
		fmt.Printf("服务 %s 已停止\n", name)
		return 0
	}
	if err := stopService(s); err != nil {
		fmt.Fprintf(os.Stderr, "停止服务 %s 失败: %v\n", name, err)
		return 1
	}
	fmt.Printf("服务 %s 已停止\n", name)
	return 0
}

func restartCommand(role string, args []string) int {
	name, code := serviceNameFlag("restart", role, args)
	if code != 0 {
		return code
	}
	m, s, code := openService(name)
	if code != 0 {
		return code
	}
	defer m.Disconnect()
	defer s.Close()
	st, err := s.Query()
	if err == nil && st.State != svc.Stopped {
		if err := stopService(s); err != nil {
			fmt.Fprintf(os.Stderr, "停止服务 %s 失败: %v\n", name, err)
			return 1
		}
	}
	if err := startService(s); err != nil {
		fmt.Fprintf(os.Stderr, "启动服务 %s 失败: %v\n", name, err)
		return 1
	}
	fmt.Printf("服务 %s 已重启\n", name)
	return 0
}

func statusCommand(role string, args []string) int {
	name, code := serviceNameFlag("status", role, args)
	if code != 0 {
		return code
	}
	m, s, code := openService(name)
	if code != 0 {
		return code
	}
	defer m.Disconnect()
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		fmt.Fprintf(os.Stderr, "查询服务 %s 失败: %v\n", name, err)
		return 1
	}
	fmt.Printf("服务 %s: %s", name, stateName(st.State))
	if st.ProcessId != 0 {
		fmt.Printf("（PID %d）", st.ProcessId)
	}
	fmt.Println()
	return 0
}

func serviceNameFlag(command, role string, args []string) (string, int) {
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	serviceName := fs.String("service-name", DefaultName(role), "Windows 服务名")
	if err := fs.Parse(args); err != nil {
		return "", 2
	}
	name := strings.TrimSpace(*serviceName)
	if name == "" {
		fmt.Fprintln(os.Stderr, "服务名不能为空")
		return "", 2
	}
	return name, 0
}

func openService(name string) (*mgr.Mgr, *mgr.Service, int) {
	m, err := mgr.Connect()
	if err != nil {
		fmt.Fprintf(os.Stderr, "连接服务控制管理器失败: %v（请以管理员身份运行）\n", err)
		return nil, nil, 1
	}
	s, err := m.OpenService(name)
	if err != nil {
		m.Disconnect()
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			fmt.Fprintf(os.Stderr, "服务 %s 不存在\n", name)
		} else {
			fmt.Fprintf(os.Stderr, "打开服务 %s 失败: %v\n", name, err)
		}
		return nil, nil, 1
	}
	return m, s, 0
}

func startService(s *mgr.Service) error {
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return err
	}
	return waitState(s, svc.Running, 30*time.Second)
}

func stopService(s *mgr.Service) error {
	if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return err
	}
	return waitState(s, svc.Stopped, serviceStopTimeout)
}

func waitState(s *mgr.Service, wanted svc.State, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == wanted {
			return nil
		}
		if wanted == svc.Running && st.State == svc.Stopped {
			return errors.New("服务启动后立即停止，请检查服务日志")
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("等待服务进入 %s 超时", stateName(wanted))
}

func applyRecovery(s *mgr.Service) {
	actions := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 15 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
	}
	_ = s.SetRecoveryActions(actions, 86400)
	_ = s.SetRecoveryActionsOnNonCrashFailures(true)
}

func parseStartType(raw string) (uint32, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "auto", "automatic":
		return mgr.StartAutomatic, nil
	case "manual", "demand":
		return mgr.StartManual, nil
	case "disabled":
		return mgr.StartDisabled, nil
	default:
		return mgr.StartManual, fmt.Errorf("无效的启动类型 %q（auto/manual/disabled）", raw)
	}
}

func defaultDisplayName(role string) string {
	if role == "server" {
		return "proxygw server"
	}
	return "proxygw client (node agent)"
}

func stateName(state svc.State) string {
	switch state {
	case svc.Stopped:
		return "STOPPED"
	case svc.StartPending:
		return "START_PENDING"
	case svc.StopPending:
		return "STOP_PENDING"
	case svc.Running:
		return "RUNNING"
	case svc.ContinuePending:
		return "CONTINUE_PENDING"
	case svc.PausePending:
		return "PAUSE_PENDING"
	case svc.Paused:
		return "PAUSED"
	default:
		return fmt.Sprintf("STATE_%d", state)
	}
}
