package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// preflight 校验远端执行条件。本机观测项由 localChecks 单独执行，不改变远端就绪结论。
func preflight(ctx context.Context, r remote, c config, result *report) bool {
	data, err := r.run(ctx, "cat -- "+quote(c.VersionFile))
	version := versionPattern.FindSubmatch(data)
	if err != nil || len(version) == 0 {
		result.add("ENV-02", "ASM 版本", "BLOCKED", "无法读取版本")
		return false
	}
	status := "PASS"
	if c.ExpectedVersion != "" && string(version[1]) != c.ExpectedVersion {
		status = "FAIL"
	}
	result.add("ENV-02", "ASM 版本", status, string(version[1]))
	ready := status == "PASS"
	for _, item := range []struct{ id, label, flag, file string }{
		{"ENV-03", "TestIP", "-x", c.TestIPPath},
		{"ENV-04", "NAC 日志", "-r", path.Join(c.LogDirectory, c.NACLogName)},
		{"ENV-05", "TAS 日志", "-r", path.Join(c.LogDirectory, c.TASLogName)},
		{"ENV-06", "EventBroker 日志", "-r", path.Join(c.LogDirectory, c.BrokerLogName)},
	} {
		status = "PASS"
		if _, err := r.run(ctx, "test "+item.flag+" "+quote(item.file)); err != nil {
			status = "BLOCKED"
			ready = false
		}
		result.add(item.id, item.label, status, item.file)
	}
	return ready
}

// localChecks 只测本机到管理端、Portal 的连通性与浏览器驱动，不依赖 SSH。
func localChecks(ctx context.Context, c config, result *report) {
	adminAPICheck(ctx, c, result)
	portalCheck(ctx, c, result)
	browserCheck(c, result)
}

func checkAdmissionBaseline(ctx context.Context, r remote, c config, result *report) {
	if net.ParseIP(c.SourceIP).To4() == nil || net.ParseIP(c.TargetIP).To4() == nil ||
		c.TargetPort < 1 || c.TargetPort > 65535 {
		return
	}
	host, err := os.Hostname()
	if err != nil || !strings.EqualFold(host, c.TerminalName) || !localIP(c.SourceIP) {
		result.add("ENV-10", "准入基线", "BLOCKED", "指定测试终端或接入源 IP 与本机不符")
		return
	}
	policy, err := r.policy(ctx, c)
	if err != nil {
		result.add("ENV-10", "准入基线", "BLOCKED", err.Error())
		return
	}
	reachable := terminalProbe(ctx, c)
	status := "PASS"
	if policy != "DENY" || reachable || ctx.Err() != nil {
		status = "BLOCKED"
	}
	result.add("ENV-10", "认证前受限基线", status, fmt.Sprintf("testIp=%s，TCP %s → %s:%d 可达=%t", policy, c.SourceIP, c.TargetIP, c.TargetPort, reachable))
}

func adminAPICheck(ctx context.Context, c config, result *report) {
	if c.DeviceID == "" {
		return
	}
	active, err := currentSession(ctx, c)
	if err != nil {
		result.add("ENV-07", "管理端设备接口", "BLOCKED", err.Error())
		return
	}
	evidence := fmt.Sprintf("DeviceID=%s，AuthType=%s，AuthTime=%s，源 IP 放行=%v", c.DeviceID, active.AuthType, active.AuthTime, active.Allowed)
	result.add("ENV-07", "管理端设备接口", "PASS", evidence)
}

func portalCheck(ctx context.Context, c config, result *report) {
	if c.PortalURL == "" {
		return
	}
	portal, err := portalAddress(c.PortalURL)
	if err != nil {
		result.add("ENV-08", "Portal 入口", "BLOCKED", err.Error())
		return
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, portal.String(), nil)
	if err != nil {
		result.add("ENV-08", "Portal 入口", "BLOCKED", err.Error())
		return
	}
	client := http.Client{
		Timeout:       8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	response, err := client.Do(request)
	if err != nil {
		result.add("ENV-08", "Portal 入口", "BLOCKED", "本机无法访问配置的 Portal。"+err.Error())
		return
	}
	response.Body.Close()
	status := "PASS"
	if response.StatusCode >= 400 {
		status = "BLOCKED"
	}
	result.add("ENV-08", "Portal 入口", status, fmt.Sprintf("HTTP %d %s", response.StatusCode, portal.Host))
}

var numericVersion = regexp.MustCompile(`\d+(?:\.\d+){1,3}`)

func browserCheck(c config, result *report) {
	if runtime.GOOS != "windows" {
		return
	}
	edge, edgeErr := edgeVersion()
	driverPath := c.EdgeDriverPath
	if driverPath == "" {
		driverPath = defaultDriverPath()
	}
	driver, driverErr := driverVersion(driverPath)
	switch {
	case edgeErr != nil:
		result.add("ENV-09", "Edge 与驱动", "BLOCKED", "未读取到本机 Edge 版本。"+edgeErr.Error())
	case driverErr != nil:
		result.add("ENV-09", "Edge 与驱动", "BLOCKED", fmt.Sprintf("Edge %s，未检测到可用驱动 %s", edge, driverPath))
	default:
		status := "PASS"
		if majorVersion(edge) != majorVersion(driver) {
			status = "FAIL"
		}
		result.add("ENV-09", "Edge 与驱动", status, fmt.Sprintf("Edge %s，驱动 %s", edge, driver))
	}
}

// edgeVersion 取已安装 Edge 的最高版本目录，避免依赖注册表或外部命令。
func edgeVersion() (string, error) {
	roots := []string{
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Microsoft", "Edge", "Application"),
		filepath.Join(os.Getenv("ProgramFiles"), "Microsoft", "Edge", "Application"),
	}
	var best string
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			version := entry.Name()
			if !entry.IsDir() || numericVersion.FindString(version) != version {
				continue
			}
			if best == "" || newerVersion(version, best) {
				best = version
			}
		}
	}
	if best == "" {
		return "", errors.New("未找到 Edge 安装目录")
	}
	return best, nil
}

func newerVersion(candidate, current string) bool {
	left, right := strings.Split(candidate, "."), strings.Split(current, ".")
	for i := 0; i < len(left) && i < len(right); i++ {
		a, aErr := strconv.Atoi(left[i])
		b, bErr := strconv.Atoi(right[i])
		if aErr != nil || bErr != nil {
			return false
		}
		if a != b {
			return a > b
		}
	}
	return len(left) > len(right)
}

func driverVersion(path string) (string, error) {
	out, err := exec.Command(path, "--version").Output()
	if err != nil {
		return "", err
	}
	version := numericVersion.FindString(string(out))
	if version == "" {
		return "", fmt.Errorf("%s 未输出版本号", path)
	}
	return version, nil
}

func majorVersion(version string) string {
	major, _, _ := strings.Cut(strings.TrimSpace(version), ".")
	return major
}

func sameVersion(actual, expected string) bool {
	trim := func(value string) string {
		return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(value)), "v")
	}
	return trim(actual) == trim(expected)
}

func readiness(c config, r *report) {
	var missing []string
	need := func(ok bool, key string) {
		if !ok {
			missing = append(missing, key)
		}
	}
	emit := func(id, label, note string) {
		if len(missing) > 0 {
			r.add(id, label, "BLOCKED", "请检查 "+strings.Join(missing, "、"))
		} else {
			r.add(id, label, "PASS", note)
		}
		missing = nil
	}
	host, err := os.Hostname()
	need(err == nil && strings.EqualFold(host, c.TerminalName), "terminalName 与本机一致")
	need(c.DeviceID != "", "deviceId")
	need(net.ParseIP(c.SourceIP).To4() != nil && localIP(c.SourceIP), "本机 sourceIp")
	need(net.ParseIP(c.TargetIP).To4() != nil, "targetIp")
	need(c.TargetPort > 0 && c.TargetPort <= 65535, "targetPort")
	need(c.PollSeconds >= 1 && c.PollSeconds <= 3600 && c.TimeoutSeconds > c.PollSeconds && c.TimeoutSeconds <= 86400, "pollSeconds/timeoutSeconds")
	_, scopeErr := expectedScope(c)
	need(scopeErr == nil, "expectedSceneId / expectedDomainIds")
	emit("CFG-TERM", "终端与探测配置", "本机名称和源地址匹配，设备编号与目标已填写")
	_, _, err = net.SplitHostPort(c.SSHAddress)
	need(err == nil, "sshAddress")
	need(c.SSHUser != "", "sshUser")
	need(os.Getenv(c.SSHPasswordEnv) != "", "SSH 密码 (sshPasswordEnv)")
	admin, err := portalAddress(c.AdminURL)
	need(err == nil && admin.Scheme == "https", "HTTPS adminUrl")
	need(c.managementToken() != "" || os.Getenv(c.adminPasswordName()) != "", "管理员密码或会话令牌")
	emit("CFG-ASM", "服务器配置", "连接字段和凭据已填写，未联网校验")
	for _, id := range []string{"AUTH-01", "AUTH-03", "AUTH-16"} {
		p, _ := loadAuthProfile(c, id)
		_, err = portalAddress(p.PortalURL)
		need(err == nil, "portalUrl")
		auto := id == "AUTH-01" && p.CreateLocalUser
		need(auto || strings.TrimSpace(p.Username) != "", "ASM 账号 username")
		need(strings.TrimSpace(p.OptionLabel) != "", "认证选项 optionLabel")
		note := "账号及密码引用已填写，未提交认证"
		if id == "AUTH-16" {
			note = "账号已填写，执行时需要飞书扫码授权"
		} else {
			need(auto || os.Getenv(p.PasswordEnv) != "", "测试账号密码 (passwordEnv)")
		}
		if p.CreateLocalUser {
			need(id == "AUTH-01", "仅本地账号可启用 createLocalUser")
			note = "自动创建测试用户，未发起请求"
			need(c.LocalUserRole != "", "localUserRole")
			need(c.LocalUserDepartment != "", "localUserDepartment")

		}
		emit("CFG-"+id, positiveCases[id]+"配置", note)
	}
}
