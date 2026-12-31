package xray

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/common"
)

// GetBinaryName returns the Xray binary filename for the current OS and architecture.
func GetBinaryName() string {
	return fmt.Sprintf("xray-%s-%s", runtime.GOOS, runtime.GOARCH)
}

// GetBinaryPath returns the full path to the Xray binary executable.
func GetBinaryPath() string {
	return config.GetBinFolderPath() + "/" + GetBinaryName()
}

// GetConfigPath returns the path to the Xray configuration file in the binary folder.
func GetConfigPath() string {
	return config.GetBinFolderPath() + "/config.json"
}

// GetGeositePath returns the path to the geosite data file used by Xray.
func GetGeositePath() string {
	return config.GetBinFolderPath() + "/geosite.dat"
}

// GetGeoipPath returns the path to the geoip data file used by Xray.
func GetGeoipPath() string {
	return config.GetBinFolderPath() + "/geoip.dat"
}

// GetIPLimitLogPath returns the path to the IP limit log file.
func GetIPLimitLogPath() string {
	return config.GetLogFolder() + "/3xipl.log"
}

// GetIPLimitBannedLogPath returns the path to the banned IP log file.
func GetIPLimitBannedLogPath() string {
	return config.GetLogFolder() + "/3xipl-banned.log"
}

// GetIPLimitBannedPrevLogPath returns the path to the previous banned IP log file.
func GetIPLimitBannedPrevLogPath() string {
	return config.GetLogFolder() + "/3xipl-banned.prev.log"
}

// GetAccessPersistentLogPath returns the path to the persistent access log file.
func GetAccessPersistentLogPath() string {
	return config.GetLogFolder() + "/3xipl-ap.log"
}

// GetAccessPersistentPrevLogPath returns the path to the previous persistent access log file.
func GetAccessPersistentPrevLogPath() string {
	return config.GetLogFolder() + "/3xipl-ap.prev.log"
}

// GetAccessLogPath reads the Xray config and returns the access log file path.
func GetAccessLogPath() (string, error) {
	config, err := os.ReadFile(GetConfigPath())
	if err != nil {
		logger.Warningf("Failed to read configuration file: %s", err)
		return "", err
	}

	jsonConfig := map[string]any{}
	err = json.Unmarshal([]byte(config), &jsonConfig)
	if err != nil {
		logger.Warningf("Failed to parse JSON configuration: %s", err)
		return "", err
	}

	if jsonConfig["log"] != nil {
		jsonLog := jsonConfig["log"].(map[string]any)
		if jsonLog["access"] != nil {
			accessLogPath := jsonLog["access"].(string)
			return accessLogPath, nil
		}
	}
	return "", err
}

// stopProcess calls Stop on the given Process instance.
func stopProcess(p *Process) {
	p.Stop()
}

// Process wraps an Xray process instance and provides management methods.
type Process struct {
	*process
}

// NewProcess creates a new Xray process and sets up cleanup on garbage collection.
func NewProcess(xrayConfig *Config) *Process {
	p := &Process{newProcess(xrayConfig)}
	runtime.SetFinalizer(p, stopProcess)
	return p
}

// NewTestProcess creates a new Xray process that uses a specific config file path.
// Used for test runs (e.g. outbound test) so the main config.json is not overwritten.
// The config file at configPath is removed when the process is stopped.
func NewTestProcess(xrayConfig *Config, configPath string) *Process {
	p := &Process{newTestProcess(xrayConfig, configPath)}
	runtime.SetFinalizer(p, stopProcess)
	return p
}

type process struct {
	mu        sync.RWMutex
	lifecycle sync.Mutex
	cmd       *exec.Cmd
	done      chan struct{} // closed when the core has exited

	version string
	apiPort int

	onlineClients []string

	config     *Config
	configPath string // if set, use this path instead of GetConfigPath() and remove on Stop
	logWriter  *LogWriter
	exitErr    error
	startTime  time.Time
}

// newProcess creates a new internal process struct for Xray.
func newProcess(config *Config) *process {
	return &process{
		version:   "Unknown",
		config:    config,
		logWriter: NewLogWriter(),
		startTime: time.Now(),
	}
}

// newTestProcess creates a process that writes and runs with a specific config path.
func newTestProcess(config *Config, configPath string) *process {
	p := newProcess(config)
	p.configPath = configPath
	return p
}

// IsRunning returns true if the Xray process is currently running.
func (p *process) IsRunning() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.done == nil {
		return false
	}
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}

// GetErr returns the last error encountered by the Xray process.
func (p *process) GetErr() error {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.exitErr
}

// GetResult returns the last log line or error from the Xray process.
func (p *process) GetResult() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	p.logWriter.mu.Lock()
	defer p.logWriter.mu.Unlock()
	if len(p.logWriter.lastLine) == 0 && p.exitErr != nil {
		return p.exitErr.Error()
	}
	return p.logWriter.lastLine
}

// GetVersion returns the version string of the Xray process.
func (p *process) GetVersion() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.version
}

// GetAPIPort returns the API port used by the Xray process.
func (p *Process) GetAPIPort() int {
	if p == nil { // no core was ever started
		return 0
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.apiPort
}

// GetConfig returns the configuration used by the Xray process.
func (p *Process) GetConfig() *Config {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.config
}

// GetOnlineClients returns the list of online clients for the Xray process.
func (p *Process) GetOnlineClients() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.onlineClients
}

// SetOnlineClients sets the list of online clients for the Xray process.
func (p *Process) SetOnlineClients(users []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.onlineClients = users
}

// GetUptime returns the uptime of the Xray process in seconds.
func (p *Process) GetUptime() uint64 {
	return uint64(time.Since(p.startTime).Seconds())
}

// refreshAPIPort updates the API port from the inbound configs.
func (p *process) refreshAPIPort() {
	for _, inbound := range p.config.InboundConfigs {
		if inbound.Tag == "api" {
			p.apiPort = inbound.Port
			break
		}
	}
}

// refreshVersion updates the version string by running the Xray binary with -version.
func (p *process) refreshVersion(binary string) {
	cmd := exec.Command(binary, "-version")
	data, err := cmd.Output()
	p.mu.Lock()
	defer p.mu.Unlock()
	if err != nil {
		p.version = "Unknown"
	} else {
		datas := bytes.Split(data, []byte(" "))
		if len(datas) <= 1 {
			p.version = "Unknown"
		} else {
			p.version = string(datas[1])
		}
	}
}

// Start launches the Xray process with the current configuration.
func (p *process) Start() (err error) {
	p.lifecycle.Lock()
	defer p.lifecycle.Unlock()
	if p.IsRunning() {
		return errors.New("xray is already running")
	}
	port, socket := p.config.apiSocket()
	if p.configPath == "" { // a test process for outbounds does not replace the running core
		resetAPIConn(port, socket)
	}

	defer func() {
		if err != nil {
			logger.Error("Failure in running xray-core process: ", err)
			p.mu.Lock()
			p.exitErr = err
			p.mu.Unlock()
		}
	}()

	err = os.MkdirAll(config.GetLogFolder(), 0o770)
	if err != nil {
		logger.Warningf("Failed to create log folder: %s", err)
	}

	if err = clearAPISocket(socket); err != nil {
		return err
	}
	configPath, err := p.writeConfig(p.config)
	if err != nil {
		return err
	}

	binary, err := ServerBinary(QuotaSelected.Load())
	if err != nil {
		return err
	}
	cmd := exec.Command(binary, "-c", configPath)
	cmd.Stdout = p.logWriter
	cmd.Stderr = p.logWriter
	endWithPanel(cmd)
	if err = cmd.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	p.mu.Lock()
	p.done = done
	p.cmd = cmd
	p.exitErr = nil
	p.refreshAPIPort()
	p.mu.Unlock()
	p.logLifecycle("xray-core started, PID: ", cmd.Process.Pid)
	go func() {
		defer close(done)
		waitErr := cmd.Wait()
		p.logLifecycle("xray-core exited, PID: ", cmd.Process.Pid)
		if waitErr != nil {
			p.mu.Lock()
			p.exitErr = waitErr
			p.mu.Unlock()
			if runtime.GOOS != "windows" || !strings.Contains(strings.ToLower(waitErr.Error()), "exit status 1") {
				logger.Error("Failure in running xray-core:", waitErr)
			}
		}
	}()
	p.refreshVersion(binary)
	return nil
}

func (p *process) writeConfig(xrayConfig *Config) (string, error) {
	data, err := json.MarshalIndent(xrayConfig, "", "  ")
	if err != nil {
		return "", common.NewErrorf("Failed to generate XRAY configuration files: %v", err)
	}
	configPath := GetConfigPath()
	if p.configPath != "" {
		configPath = p.configPath
	}
	tmp, err := os.CreateTemp(filepath.Dir(configPath), ".xray-*.tmp")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), configPath)
	}
	if err != nil {
		return "", common.NewErrorf("Failed to write configuration file: %v", err)
	}
	return configPath, nil
}

// WriteSnapshot rewrites config.json without changing what the core is taken to run.
func (p *process) WriteSnapshot(xrayConfig *Config) error {
	p.lifecycle.Lock()
	defer p.lifecycle.Unlock()
	_, err := p.writeConfig(xrayConfig)
	return err
}

// Applied records a config the running core was brought to through its API.
func (p *process) Applied(xrayConfig *Config) error {
	p.lifecycle.Lock()
	defer p.lifecycle.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.config = xrayConfig
	_, err := p.writeConfig(xrayConfig)
	return err
}

// logLifecycle records starts and exits of the serving core; test runs stay at debug level.
func (p *process) logLifecycle(args ...any) {
	if p.configPath != "" {
		logger.Debug(args...)
		return
	}
	logger.Info(args...)
}

// Stop terminates the running Xray process.
func (p *process) Stop() error {
	p.lifecycle.Lock()
	defer p.lifecycle.Unlock()
	if !p.IsRunning() {
		return errors.New("xray is not running")
	}

	p.logLifecycle("stopping xray-core, PID: ", p.cmd.Process.Pid)

	// Remove temporary config file used for test runs so main config is never touched
	if p.configPath != "" {
		if p.configPath != GetConfigPath() {
			// Check if file exists before removing
			if _, err := os.Stat(p.configPath); err == nil {
				_ = os.Remove(p.configPath)
			}
		}
	}

	if runtime.GOOS == "windows" {
		return p.cmd.Process.Kill()
	} else {
		if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
			return err
		}
		select {
		case <-p.done:
			return nil
		case <-time.After(5 * time.Second):
			logger.Warning("xray-core did not stop after SIGTERM, killing process")
			return p.cmd.Process.Kill()
		}
	}
}

// ErrRefused marks a config the core itself rejects, as opposed to a check that could not run.
var ErrRefused = errors.New("xray refused the config")

// Validate runs the core's own config check, so a broken config can be refused while
// the old one is still serving.
func Validate(config *Config) error {
	data, err := json.Marshal(config)
	if err != nil {
		return err
	}
	binary, err := ServerBinary(QuotaSelected.Load())
	if err != nil {
		return err
	}
	return TestConfig(binary, data)
}

// TestConfig returns ErrRefused when the core does not load data or crashes on it, and nil when it
// does or cannot be asked: a check that cannot run must not block anything.
func TestConfig(binary string, data []byte) error {
	if _, err := os.Stat(binary); err != nil {
		return nil
	}
	file, err := os.CreateTemp("", "xray-check-*.json")
	if err != nil {
		logger.Warning("xray config not checked:", err)
		return nil
	}
	defer os.Remove(file.Name())
	_, err = file.Write(data)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		logger.Warning("xray config not checked:", err)
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, binary, "run", "-test", "-c", file.Name()).CombinedOutput()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 23 { // the core's "bad config"
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		return fmt.Errorf("%w: %s", ErrRefused, lines[len(lines)-1])
	}
	if i := bytes.Index(out, []byte("panic: ")); err != nil && i >= 0 { // it would do the same at the real start
		line, _, _ := strings.Cut(string(out[i:]), "\n")
		return fmt.Errorf("%w: %s", ErrRefused, line)
	}
	if err != nil {
		logger.Warning("could not check the config with xray:", err)
	}
	return nil
}

// writeCrashReport writes a crash report to the binary folder with a timestamped filename.
func writeCrashReport(m []byte) (string, error) {
	crashReportPath := config.GetBinFolderPath() + "/core_crash_" + time.Now().Format("20060102_150405") + ".log"
	return crashReportPath, os.WriteFile(crashReportPath, m, 0o600)
}
