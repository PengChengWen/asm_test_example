package main

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// 这里的默认值同时用于界面预填和新建配置，避免每换一台终端都要重填一遍固定项。
const (
	defaultAdminURL        = "https://172.20.29.126:8443"
	defaultAdminAccount    = "admin"
	defaultExpectedVersion = "6.0.6039.4770"
	defaultSSHAddress      = "172.20.29.126:22"
	defaultSSHUser         = "root"
	defaultLogDirectory    = "/opt/SJRJ/InG/data/tmp/logs"
	defaultPortalURL       = "http://172.20.29.126/access/ui/index.html?index_redirec=1&ascid=11:11:11:11:11:11&basip=clean&isAuth=1"
	defaultTestIPPath      = "/opt/SJRJ/InG/asm/sbin/testIp"
	defaultVersionFile     = "/opt/SJRJ/InG/etc/version.ini"
	defaultNACLogName      = "nacserviced.log"
	defaultTASLogName      = "tas-serviced.log"
	defaultBrokerLogName   = "eventbroker.log"
	defaultAdminTokenEnv   = "ASM_ADMIN_TOKEN"
	defaultSSHPasswordEnv  = "ASM_SSH_PASSWORD"
	defaultClientTokenEnv  = "ASM_CLIENT_TOKEN"
	defaultLocalPassword   = "ASM_TEST_USER_PASSWORD"
	defaultADPassword      = "ASM_AD_TEST_PASSWORD"
	defaultTargetPort      = 445
	defaultPollSeconds     = 5
	defaultTimeoutSeconds  = 900
)

// 设备注册页的默认填写值，避免每台未登记终端都先停在注册表单。
const (
	defaultRegisterRealName = "测试用户"
	defaultRegisterPhone    = "13800000000"
	defaultRegisterEmail    = "test@example.com"
	defaultRegisterRemark   = "asm-test 自动化注册"
)

// authProfileDefault 描述每条认证用例的固定项，账号与密码仍由使用者填写。
type authProfileDefault struct {
	ID, Option, PasswordEnv string
}

var authProfileDefaults = []authProfileDefault{
	{"AUTH-01", "用户名密码", defaultLocalPassword},
	{"AUTH-02", "用户名密码", defaultLocalPassword},
	{"AUTH-03", "AD域", defaultADPassword},
	{"AUTH-04", "AD域", defaultADPassword},
	{"AUTH-16", "飞书认证", ""},
}

// applyDefaults 只补空值，不覆盖使用者已经填写的任何内容。
func applyDefaults(c config) config {
	def := func(target *string, value string) {
		if strings.TrimSpace(*target) == "" {
			*target = value
		}
	}
	def(&c.AdminURL, defaultAdminURL)
	def(&c.AdminAccount, defaultAdminAccount)
	def(&c.ExpectedVersion, defaultExpectedVersion)
	def(&c.AdminTokenEnv, defaultAdminTokenEnv)
	def(&c.SSHPasswordEnv, defaultSSHPasswordEnv)
	def(&c.ClientTokenEnv, defaultClientTokenEnv)
	def(&c.LocalUserPasswordEnv, defaultLocalPassword)
	def(&c.LogDirectory, defaultLogDirectory)
	def(&c.PortalURL, defaultPortalURL)
	def(&c.RegisterRealName, defaultRegisterRealName)
	def(&c.RegisterPhone, defaultRegisterPhone)
	def(&c.RegisterEmail, defaultRegisterEmail)
	def(&c.RegisterRemark, defaultRegisterRemark)
	def(&c.TestIPPath, defaultTestIPPath)
	def(&c.VersionFile, defaultVersionFile)
	def(&c.NACLogName, defaultNACLogName)
	def(&c.TASLogName, defaultTASLogName)
	def(&c.BrokerLogName, defaultBrokerLogName)
	def(&c.SSHUser, defaultSSHUser)
	def(&c.EdgeDriverPath, defaultDriverPath())
	if c.SSHAddress == "" {
		c.SSHAddress = defaultSSHAddress
	} else if _, _, err := net.SplitHostPort(c.SSHAddress); err != nil {
		c.SSHAddress = net.JoinHostPort(strings.TrimSpace(c.SSHAddress), "22")
	}
	if c.TargetPort == 0 {
		c.TargetPort = defaultTargetPort
	}
	if c.PollSeconds == 0 {
		c.PollSeconds = defaultPollSeconds
	}
	if c.TimeoutSeconds == 0 {
		c.TimeoutSeconds = defaultTimeoutSeconds
	}
	if c.AuthProfiles == nil {
		c.AuthProfiles = map[string]authProfile{}
	}
	for _, item := range authProfileDefaults {
		profile := c.AuthProfiles[item.ID]
		if profile.OptionLabel == "" {
			profile.OptionLabel = item.Option
		}
		if profile.PasswordEnv == "" {
			profile.PasswordEnv = item.PasswordEnv
		}
		c.AuthProfiles[item.ID] = profile
	}
	// 本地账号与 AD 账号在正负向两条用例上必须一致，缺一边时用另一边补齐。
	sync := func(from, to string) {
		source, target := c.AuthProfiles[from], c.AuthProfiles[to]
		if target.Username == "" {
			target.Username = source.Username
		}
		if target.LoginUsername == "" {
			target.LoginUsername = source.LoginUsername
		}
		if source.Username == "" {
			source.Username = target.Username
		}
		if source.LoginUsername == "" {
			source.LoginUsername = target.LoginUsername
		}
		c.AuthProfiles[from], c.AuthProfiles[to] = source, target
	}
	sync("AUTH-01", "AUTH-02")
	sync("AUTH-03", "AUTH-04")
	if c.Username == "" {
		c.Username = c.AuthProfiles["AUTH-01"].Username
	}
	if c.TerminalName == "" {
		if hostname, err := os.Hostname(); err == nil {
			c.TerminalName = hostname
		}
	}
	if c.SourceIP == "" {
		c.SourceIP = localIPv4For(hostOf(c.SSHAddress))
	}
	return c
}

func hostOf(address string) string {
	if host, _, err := net.SplitHostPort(address); err == nil {
		return host
	}
	return address
}

// localIPv4For 取本机到目标地址所用的源地址；UDP 连接不产生实际报文。
func localIPv4For(host string) string {
	if host != "" {
		connection, err := net.DialTimeout("udp4", net.JoinHostPort(host, "9"), 2*time.Second)
		if err == nil {
			address, ok := connection.LocalAddr().(*net.UDPAddr)
			connection.Close()
			if ok && address.IP.To4() != nil && !address.IP.IsLoopback() {
				return address.IP.String()
			}
		}
	}
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, current := range addresses {
		ip, _, err := net.ParseCIDR(current.String())
		if err != nil || ip.IsLoopback() || ip.To4() == nil {
			continue
		}
		if ip.IsLinkLocalUnicast() {
			continue
		}
		return ip.String()
	}
	return ""
}

// defaultDriverPath 优先使用随包分发的驱动，其次使用 PATH 中的 msedgedriver。
func defaultDriverPath() string {
	candidates := []string{
		filepath.Join("tools", "msedgedriver.exe"),
		"msedgedriver.exe",
	}
	if executable, err := os.Executable(); err == nil {
		dir := filepath.Dir(executable)
		candidates = append(candidates,
			filepath.Join(dir, "msedgedriver.exe"),
			filepath.Join(dir, "..", "tools", "msedgedriver.exe"))
	}
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	if found, err := exec.LookPath("msedgedriver.exe"); err == nil {
		return found
	}
	return "msedgedriver.exe"
}
