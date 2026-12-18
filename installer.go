package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const maxAgentSize = 1 << 30

// ServerServiceProvider::initClientInstallFile embeds the destination in the
// filename. Only accept a name for the configured host, port and protocol.
func agentPackage(c config, prefix string, special bool) (string, error) {
	u, err := portalAddress(c.PortalURL)
	if err != nil {
		return "", err
	}
	admin, err := portalAddress(c.AdminURL)
	host, _, sshErr := net.SplitHostPort(c.SSHAddress)
	if err != nil || sshErr != nil || !strings.EqualFold(host, u.Hostname()) || !strings.EqualFold(host, admin.Hostname()) {
		return "", errors.New("自动安装需要 Portal、管理端和 SSH 指向同一台 ASM")
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 || strings.ContainsAny(host, `/\:*?"<>|`) || host == "" {
		return "", errors.New("安装包主机名或端口无效")
	}
	base := host + "_" + port + "_" + u.Scheme + "_"
	if !strings.EqualFold(prefix, base+"0") && !strings.EqualFold(prefix, base+"1") {
		return "", errors.New("Portal 返回的 winClientNameStr 缺失或与当前 ASM 地址、端口、协议不一致")
	}
	if special {
		return "clientzip/" + prefix + "_IsSetup_Agent.zip.exe", nil
	}
	return prefix + "_IsSetup_Agent.exe", nil
}

func downloadAgent(ctx context.Context, c config, logs remote, dir string) (string, string, error) {
	// Validate the configured origin before making a Portal request.
	u, err := portalAddress(c.PortalURL)
	admin, ae := portalAddress(c.AdminURL)
	if err != nil || ae != nil || !strings.EqualFold(u.Hostname(), admin.Hostname()) {
		return "", "", errors.New("Portal 与管理端地址不一致")
	}
	a, err := openPortalAPI(ctx, c, authProfile{PortalURL: c.PortalURL})
	if err != nil {
		return "", "", fmt.Errorf("读取 Portal 安装信息失败：%w", err)
	}
	defer a.client.CloseIdleConnections()
	name, err := agentPackage(c, a.agentPrefix, a.specialAgent)
	if err != nil {
		return "", "", err
	}
	if logs.client == nil {
		logs, err = openRemote(c)
		if err != nil {
			return "", "", fmt.Errorf("无法通过可信 SSH 校验安装包：%w", err)
		}
		defer logs.client.Close()
	}
	// The Portal may use plain HTTP. Obtain the expected digest independently
	// from the host-key-checked SSH session, never from the download response.
	out, err := logs.run(ctx, "sha256sum -- "+quote("/opt/SJRJ/InG/var/www/html/download/"+name))
	fields := strings.Fields(string(out))
	if err != nil || len(fields) < 2 || len(fields[0]) != 64 {
		return "", "", fmt.Errorf("ASM 无法提供 %s 的 SHA256，请核对下载目录和 SSH 权限", name)
	}
	if _, err = hex.DecodeString(fields[0]); err != nil {
		return "", "", errors.New("ASM 返回的 SHA256 格式错误")
	}
	fmt.Fprintln(console, "CLI-02 从当前 ASM 下载并校验", name)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.origin+"/download/"+name, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("User-Agent", browserUserAgent)
	req.Header.Set("Referer", c.PortalURL)
	// Keep the Portal transport's source IP and no-redirect policy. The outer
	// install deadline covers large downloads instead of the API's 10 seconds.
	client := *a.client
	client.Timeout = 0
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ContentLength > maxAgentSize {
		return "", "", fmt.Errorf("安装包下载异常 HTTP %d，长度 %d", resp.StatusCode, resp.ContentLength)
	}
	dest := filepath.Join(dir, path.Base(name))
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", "", err
	}
	size, err := io.Copy(f, io.LimitReader(resp.Body, maxAgentSize+1))
	closeErr := f.Close()
	if err != nil {
		return "", "", err
	}
	if closeErr != nil {
		return "", "", closeErr
	}
	if size < 2 || size > maxAgentSize {
		return "", "", errors.New("安装包大小异常")
	}
	return dest, fields[0], nil
}

func verifyAgent(file, expected string, args []string) ([]string, error) {
	if !filepath.IsAbs(file) || !strings.EqualFold(filepath.Ext(file), ".exe") || len(expected) != 64 {
		return nil, errors.New("指定本地安装包时须提供 EXE 绝对路径和 SHA256")
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	hash := sha256.New()
	reader := io.TeeReader(f, hash)
	header, err := io.ReadAll(io.LimitReader(reader, 2<<20))
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(header, []byte("MZ")) {
		return nil, errors.New("安装包缺少 Windows EXE 文件头")
	}
	if _, err = io.Copy(io.Discard, reader); err != nil {
		return nil, err
	}
	if !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), expected) {
		return nil, errors.New("安装包 SHA256 不匹配，已取消执行")
	}
	if len(args) > 0 {
		return args, nil
	}
	if bytes.Contains(header, []byte("Inno Setup Setup Data")) || bytes.Contains(header, []byte("Inno Setup Setup Loader")) {
		return []string{"/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"}, nil
	}
	return []string{"/S"}, nil
}

func installAgent(parent context.Context, c config, r *report, logs remote) {
	fail := func(msg string) { r.add("CLI-02", "安装客户端", "BLOCKED", msg) }
	if c.TimeoutSeconds < 1 || c.PollSeconds < 1 {
		fail("安装超时和轮询间隔必须为正数")
		return
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(c.TimeoutSeconds)*time.Second)
	defer cancel()
	status, err := deviceState(ctx, c)
	if err != nil {
		fail("无法确认设备状态：" + err.Error())
		return
	}
	if !status.SourceKnown {
		fail("指定设备未关联本机源 IP，取消安装")
		return
	}
	local, err := installedAgent()
	if err != nil {
		fail("无法检查本机客户端：" + err.Error())
		return
	}
	if local != "" {
		fail("本机已存在客户端，保留现有安装并跳过全新安装：" + local)
		return
	}
	if status.InstallClient || status.AgentVersion != "" {
		fail("ASM 已记录客户端，避免重复安装，请核对本机与设备记录")
		return
	}
	file, digest := c.InstallerPath, c.InstallerSHA256
	if file == "" {
		dir, err := os.MkdirTemp("", "asm-agent-*")
		if err != nil {
			fail(err.Error())
			return
		}
		defer os.RemoveAll(dir)
		file, digest, err = downloadAgent(ctx, c, logs, dir)
		if err != nil {
			fail(err.Error())
			return
		}
	}
	args, err := verifyAgent(file, digest, c.InstallerArgs)
	if err != nil {
		fail(err.Error())
		return
	}
	evidence := filepath.Base(file) + " SHA256=" + digest
	fmt.Fprintln(console, "CLI-02 校验通过，开始静默安装", evidence)
	cmd := exec.CommandContext(ctx, file, args...)
	cmd.Dir = filepath.Dir(file)
	var code uint32
	if err = cmd.Start(); err == nil {
		err = cmd.Wait()
		if cmd.ProcessState != nil {
			code = uint32(cmd.ProcessState.ExitCode())
		}
	} else if ctx.Err() == nil {
		// Only a failed start may be retried. Never run an installer twice on exit errors.
		code, err = retryElevated(ctx, cmd, err)
	}
	if ctx.Err() != nil {
		fail("等待安装超时或取消，请先核对安装进程和终端状态，避免重复安装")
		return
	}
	if code == 3010 {
		fail("客户端安装要求重启，未自动重启终端")
		return
	}
	if code != 0 && code != 1 {
		fail(fmt.Sprintf("安装程序退出码 %d，请核对 installerArgs 和安装日志", code))
		return
	}
	if err != nil && code != 1 {
		fail("安装程序执行失败：" + err.Error())
		return
	}
	// Some launchers exit before the agent registers. Exit 1 alone is not
	// proof of success. Require a fresh installed/online report for this IP.
	if code == 1 {
		evidence += "，安装程序退出码 1"
		wait, stop := context.WithTimeout(ctx, 90*time.Second)
		defer stop()
		ctx = wait
	}
	fmt.Fprintf(console, "CLI-02 安装程序退出码 %d，等待设备 %s 上报安装状态、在线和版本\n", code, c.DeviceID)
	for {
		s, e := deviceState(ctx, c)
		if e == nil && s.SourceKnown && s.InstallClient && s.Online && s.AgentVersion != "" {
			v, msg := deployVerdict(s, c.ExpectedAgentVersion)
			r.add("CLI-02", "安装后上线与版本", v, evidence+"，"+msg)
			return
		}
		select {
		case <-ctx.Done():
			fail(evidence + "，安装程序已退出，未等到当前 ASM 确认安装、上线和版本")
			return
		case <-time.After(time.Duration(c.PollSeconds) * time.Second):
		}
	}
}
