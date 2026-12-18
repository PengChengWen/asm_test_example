package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
	"golang.org/x/text/encoding/simplifiedchinese"
)

//go:embed cases.csv
var catalog string

type config struct {
	negativeUser         string
	LogoutBeforeAuth     bool              `json:"logoutBeforeAuth"`
	ExpectedScene        map[string]string `json:"expectedScene"`
	SceneName            string            `json:"sceneName"`
	ScenePriority        int               `json:"scenePriority"`
	InstallerPath        string            `json:"installerPath"`
	InstallerSHA256      string            `json:"installerSHA256"`
	InstallerArgs        []string          `json:"installerArgs"`
	AdminPasswordEnv     string            `json:"adminPasswordEnv"`
	sessionToken         string
	localSecret          string
	AdminURL             string                 `json:"adminUrl"`
	ExpectedVersion      string                 `json:"expectedVersion"`
	ExpectedSceneID      string                 `json:"expectedSceneId"`
	ExpectedDomainIDs    string                 `json:"expectedDomainIds"`
	ExpectedAgentVersion string                 `json:"expectedAgentVersion"`
	AdminAccount         string                 `json:"adminAccount"`
	AdminTokenEnv        string                 `json:"adminTokenEnv"`
	AdminCAFile          string                 `json:"adminCaFile"`
	AdminServerName      string                 `json:"adminServerName"`
	SSHAddress           string                 `json:"sshAddress"`
	SSHUser              string                 `json:"sshUser"`
	SSHKnownHosts        string                 `json:"sshKnownHosts"`
	SSHPasswordEnv       string                 `json:"sshPasswordEnv"`
	LogDirectory         string                 `json:"logDirectory"`
	TestIPPath           string                 `json:"testIpPath"`
	VersionFile          string                 `json:"versionFile"`
	NACLogName           string                 `json:"nacLogName"`
	TASLogName           string                 `json:"tasLogName"`
	BrokerLogName        string                 `json:"brokerLogName"`
	TerminalName         string                 `json:"terminalName"`
	SourceIP             string                 `json:"sourceIp"`
	TargetIP             string                 `json:"targetIp"`
	DeviceID             string                 `json:"deviceId"`
	Username             string                 `json:"username"`
	ClientTokenEnv       string                 `json:"clientTokenEnv"`
	LocalUserPasswordEnv string                 `json:"localUserPasswordEnv"`
	LocalUserRole        string                 `json:"localUserRole"`
	LocalUserDepartment  string                 `json:"localUserDepartment"`
	PortalURL            string                 `json:"portalUrl"`
	EdgeDriverPath       string                 `json:"edgeDriverPath"`
	RegisterRealName     string                 `json:"registerRealName"`
	RegisterDepartment   string                 `json:"registerDepartment"`
	RegisterPhone        string                 `json:"registerPhone"`
	RegisterEmail        string                 `json:"registerEmail"`
	RegisterRemark       string                 `json:"registerRemark"`
	SkipRegisterAudit    bool                   `json:"skipRegisterAudit"`
	AuthProfiles         map[string]authProfile `json:"authProfiles"`
	TargetPort           int                    `json:"targetPort"`
	PollSeconds          int                    `json:"pollSeconds"`
	TimeoutSeconds       int                    `json:"timeoutSeconds"`
}

type step struct {
	ID, Name, Status, Evidence, Case string
	Time                             time.Time
}

type report struct {
	Mode, Server, Terminal, Device, Method string
	Case                                   string
	Started                                time.Time
	Steps                                  []step
	Summary                                summary
}

type summary struct{ Pass, Fail, Blocked, NotRun int }

// console 是执行过程的实时输出目标。命令行指向标准输出，界面模式下切到当前任务的日志缓冲。
var console io.Writer = os.Stdout

func (r *report) add(id, name, status, evidence string) {
	entry := step{ID: id, Name: name, Status: status, Evidence: evidence, Time: time.Now().Round(0)}
	if r.Case != "" && !strings.EqualFold(r.Case, id) {
		entry.Case = r.Case
	}
	r.Steps = append(r.Steps, entry)
	fmt.Fprintf(console, "%s %s %s\n", id, status, evidence)
}

func (r *report) has(id string) bool {
	for _, entry := range r.Steps {
		if !strings.EqualFold(entry.ID, id) {
			continue
		}
		if r.Case == "" || entry.Case == r.Case || strings.EqualFold(entry.ID, r.Case) {
			return true
		}
	}
	return false
}

func (r report) summarize() summary {
	var counts summary
	for _, entry := range r.Steps {
		switch entry.Status {
		case "PASS":
			counts.Pass++
		case "FAIL":
			counts.Fail++
		case "BLOCKED":
			counts.Blocked++
		default:
			counts.NotRun++
		}
	}
	return counts
}

func dash(value string) string {
	if strings.TrimSpace(value) == "" {
		return "--"
	}
	return value
}

const reportPage = `<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>ASM 测试报告</title><style>
body{font:15px/1.55 system-ui,"Segoe UI","Microsoft YaHei",sans-serif;margin:2.5rem auto;max-width:1180px;padding:0 1.5rem;color:#1f2328;background:#fff}
h1{font-size:1.55rem;margin:0 0 .35rem}
.meta{color:#57606a;margin:0 0 1.1rem}
.cards{display:flex;gap:.7rem;margin:1.1rem 0 1.5rem;flex-wrap:wrap}
.card{border:1px solid #d0d7de;border-radius:8px;padding:.6rem 1.1rem;min-width:92px}
.card span{display:block;color:#57606a;font-size:.82rem}
.card b{font-size:1.45rem;line-height:1.2}
table{border-collapse:collapse;width:100%;font-size:.9rem}
th,td{padding:.55rem .6rem;text-align:left;border-bottom:1px solid #e4e8ec;vertical-align:top}
th{background:#f6f8fa;font-weight:600;position:sticky;top:0}
td.ev{color:#24292f}
small{color:#6e7781}
.PASS{color:#1a7f37;font-weight:600}.FAIL{color:#cf222e;font-weight:600}.BLOCKED{color:#9a6700;font-weight:600}.NOT_RUN{color:#6e7781}
</style><h1>ASM 测试报告</h1><p class="meta">模式 {{.Mode}}　服务器 {{dash .Server}}　终端 {{dash .Terminal}}　设备 {{dash .Device}}　用例 {{dash .Method}}　开始 {{.Started}}</p>
<div class="cards"><div class="card"><span>通过</span><b class="PASS">{{.Summary.Pass}}</b></div><div class="card"><span>失败</span><b class="FAIL">{{.Summary.Fail}}</b></div><div class="card"><span>阻塞</span><b class="BLOCKED">{{.Summary.Blocked}}</b></div><div class="card"><span>未执行</span><b class="NOT_RUN">{{.Summary.NotRun}}</b></div></div>
<table><tr><th>认证用例</th><th>检查编号</th><th>检查</th><th>状态</th><th>证据</th></tr>{{range .Steps}}<tr><td>{{if .Case}}{{.Case}}{{else}}{{.ID}}{{end}}</td><td>{{.ID}}</td><td>{{.Name}}</td><td class="{{.Status}}">{{.Status}}</td><td class="ev">{{.Evidence}}<br><small>{{.Time}}</small></td></tr>{{end}}</table></html>`

func writeReport(root string, r report) error {
	dir, err := writeReportTo(root, r)
	if err != nil {
		return err
	}
	fmt.Fprintln(console, dir)
	return nil
}

func writeReportTo(root string, r report) (string, error) {
	dir := filepath.Join(root, r.Started.UTC().Format("20060102T150405.000000000Z"))
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	r.Summary = r.summarize()
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", err
	}
	var html bytes.Buffer
	page := template.Must(template.New("report").Funcs(template.FuncMap{"dash": dash}).Parse(reportPage))
	if err := page.Execute(&html, r); err != nil {
		return "", err
	}
	for name, contents := range map[string][]byte{"report.html": html.Bytes(), "results.json": data, "cases.csv": []byte("\ufeff" + catalog)} {
		if err := os.WriteFile(filepath.Join(dir, name), contents, 0600); err != nil {
			return "", err
		}
	}
	return dir, nil
}

func readConfig(name string) (config, error) {
	var c config
	data, err := os.ReadFile(name)
	if err != nil {
		return c, err
	}
	decoder := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(data, []byte("\ufeff"))))
	decoder.DisallowUnknownFields()
	err = decoder.Decode(&c)
	return c, err
}

type remote struct{ client *ssh.Client }

func openRemote(c config) (remote, error) {
	var missing []string
	if c.SSHAddress == "" {
		missing = append(missing, "sshAddress")
	}
	if c.SSHUser == "" {
		missing = append(missing, "sshUser")
	}
	password := os.Getenv(c.SSHPasswordEnv)
	if password == "" {
		missing = append(missing, "环境变量 "+c.SSHPasswordEnv)
	}
	if len(missing) > 0 {
		return remote{}, errors.New("请先填写 " + strings.Join(missing, "、"))
	}
	known := c.SSHKnownHosts
	if known == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return remote{}, err
		}
		known = filepath.Join(home, ".ssh", "known_hosts")
	}
	verify, err := knownhosts.New(known)
	if err != nil {
		return remote{}, fmt.Errorf("无法读取 SSH 主机密钥文件 %s：%w", known, err)
	}
	connection, err := net.DialTimeout("tcp", c.SSHAddress, 6*time.Second)
	if err != nil {
		return remote{}, err
	}
	connection.SetDeadline(time.Now().Add(10 * time.Second))
	sshConn, channels, requests, err := ssh.NewClientConn(connection, c.SSHAddress, &ssh.ClientConfig{
		User: c.SSHUser, Auth: []ssh.AuthMethod{ssh.Password(password)}, HostKeyCallback: verify,
	})
	if err != nil {
		connection.Close()
		return remote{}, err
	}
	connection.SetDeadline(time.Time{})
	return remote{ssh.NewClient(sshConn, channels, requests)}, nil
}

func (r remote) run(ctx context.Context, command string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Opening a channel can also hang when an agent changes network routes.
	type reply struct {
		data []byte
		err  error
	}
	done := make(chan reply, 1)
	go func() {
		session, err := r.client.NewSession()
		if err != nil {
			done <- reply{err: err}
			return
		}
		defer session.Close()
		data, err := session.Output(command)
		done <- reply{data, err}
	}()
	select {
	case result := <-done:
		return result.data, result.err
	case <-ctx.Done():
		_ = r.client.Close()
		return nil, ctx.Err()
	}
}

func quote(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'" }

var versionPattern = regexp.MustCompile(`(?im)^\s*(?:ShowEngine|engine)\s*=\s*"?([\w.()-]+)`)

func (r remote) policy(ctx context.Context, c config) (string, error) {
	out, err := r.run(ctx, quote(c.TestIPPath)+" "+quote(c.SourceIP)+" "+quote(c.TargetIP))
	if err != nil {
		return "", err
	}
	return classifyPolicy(string(out))
}

func classifyPolicy(output string) (string, error) {
	if !utf8.ValidString(output) {
		decoded, _ := simplifiedchinese.GB18030.NewDecoder().String(output)
		output = decoded
	}
	deny := strings.Contains(output, "禁止") || strings.Contains(output, "阻断") || strings.Contains(output, "不允许") || strings.Contains(output, "未放行") || strings.Contains(output, "拒绝")
	affirmative := strings.NewReplacer("不允许", "", "未放行", "").Replace(output)
	allow := strings.Contains(affirmative, "允许") || strings.Contains(affirmative, "放行")
	switch {
	case allow && !deny:
		return "ALLOW", nil
	case deny && !allow:
		return "DENY", nil
	default:
		return "", errors.New("testIp 未返回单一可识别的策略判定")
	}
}

func terminalProbe(ctx context.Context, c config) bool {
	dialer := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(c.SourceIP)}}
	connection, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(c.TargetIP, strconv.Itoa(c.TargetPort)))
	if err != nil {
		return false
	}
	connection.Close()
	return true
}

type logCursor struct {
	file, inode string
	offset      int64
}

func (r remote) cursor(ctx context.Context, file string) (logCursor, error) {
	data, err := r.run(ctx, "stat -Lc '%i %s' -- "+quote(file))
	if err != nil {
		return logCursor{}, err
	}
	fields := strings.Fields(string(data))
	if len(fields) != 2 {
		return logCursor{}, errors.New("无法识别日志位置")
	}
	offset, err := strconv.ParseInt(fields[1], 10, 64)
	return logCursor{file, fields[0], offset}, err
}

func (r remote) next(ctx context.Context, from logCursor) (logCursor, string, error) {
	to, err := r.cursor(ctx, from.file)
	if err != nil {
		return from, "", err
	}
	if to.inode != from.inode || to.offset < from.offset || to.offset-from.offset > 4<<20 {
		return from, "", errors.New("日志已轮转、截断或超过单次读取上限，观测不完整")
	}
	if to.offset == from.offset {
		return from, "", nil
	}
	cmd := fmt.Sprintf("tail -c +%d -- %s | head -c %d", from.offset+1, quote(from.file), to.offset-from.offset)
	data, err := r.run(ctx, cmd)
	if err != nil {
		return from, "", err
	}
	current, err := r.cursor(ctx, from.file)
	if err != nil || current.inode != from.inode || int64(len(data)) != to.offset-from.offset {
		return from, "", errors.New("日志读取期间发生变化，观测不完整")
	}
	last := bytes.LastIndexByte(data, '\n') + 1
	from.offset += int64(last)
	return from, string(data[:last]), nil
}

type cycles struct {
	start     string
	trace     string
	finished  map[string]bool
	completed []string
	unhealthy bool
	failed    bool
}

func (c *cycles) consume(text string) {
	for _, line := range strings.Split(text, "\n") {
		var entry struct{ Msg, TraceID, Level string }
		structured := strings.HasPrefix(strings.TrimSpace(line), "{")
		if structured {
			if json.Unmarshal([]byte(line), &entry) != nil {
				continue
			}
		} else {
			entry.Msg = strings.TrimSpace(line)
		}
		if entry.TraceID != "" && c.finished[entry.TraceID] {
			continue
		}
		if entry.Msg == "CalculateAll Start" {
			if c.start != "" && c.trace == entry.TraceID {
				continue
			}
			c.trace = entry.TraceID
			c.start = eventTime(line)
			c.unhealthy = false
			continue
		}
		if c.start == "" || c.trace != entry.TraceID {
			continue
		}
		if strings.EqualFold(entry.Level, "error") || (!structured && strings.Contains(line, "\tERROR\t")) {
			c.unhealthy = true
		}
		if entry.Msg == "CalculateAll Done" {
			if c.trace != "" {
				if c.finished == nil {
					c.finished = make(map[string]bool)
				}
				c.finished[c.trace] = true
			}
			c.failed = c.failed || c.unhealthy
			if !c.unhealthy && len(c.completed) < 3 {
				window := c.start + " → " + eventTime(line)
				if c.trace != "" {
					window += "  traceid=" + c.trace
				}
				c.completed = append(c.completed, window)
			}
			c.start = ""
		}
	}
}

const browserUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"

var timestampPattern = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?`)

func eventTime(line string) string {
	if t := timestampPattern.FindString(line); t != "" {
		return t
	}
	return "日志时间未知"
}

// adminClient 返回管理端请求客户端；配置了 CA 文件时固定校验该证书（不依赖系统 CA 与 SAN）。
func adminClient(c config) (*http.Client, error) {
	client := &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if strings.TrimSpace(c.AdminCAFile) == "" {
		return client, nil
	}
	data, err := os.ReadFile(c.AdminCAFile)
	if err != nil {
		return nil, errors.New("读取管理端 CA 证书失败：" + err.Error())
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("管理端 CA 证书不是有效的 PEM")
	}
	pinned, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, errors.New("管理端 CA 证书无法解析：" + err.Error())
	}
	// 管控端证书常见自签且只有 CN。这里改为固定证书校验：必须与配置的文件完全一致且在有效期内。
	verify := func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 || !state.PeerCertificates[0].Equal(pinned) {
			return errors.New("管理端证书与配置的管理端 CA 证书不一致")
		}
		now := time.Now()
		if now.Before(pinned.NotBefore) || now.After(pinned.NotAfter) {
			return errors.New("管理端证书不在有效期内")
		}
		return nil
	}
	client.Transport = &http.Transport{
		Proxy:             http.ProxyFromEnvironment,
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, VerifyConnection: verify, MinVersion: tls.VersionTLS12},
	}
	return client, nil
}

func adminPOST(ctx context.Context, c config, route string, payload any) (json.RawMessage, error) {
	base, err := url.Parse(c.AdminURL)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil {
		return nil, errors.New("需配置受信任 HTTPS 管理地址")
	}
	thirdParty := strings.HasPrefix(route, "/backend/thirdApi/")
	token := c.managementToken()
	if thirdParty {
		token = os.Getenv(c.ClientTokenEnv)
	}
	if token == "" {
		return nil, errors.New("管理端令牌环境变量未配置")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	method := http.MethodPost
	if payload == nil {
		method = http.MethodGet
		body = nil
	}
	req, err := http.NewRequestWithContext(ctx, method, base.ResolveReference(&url.URL{Path: route}).String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	// 管理端令牌绑定登录浏览器标识；统一用常规 Chrome UA，避免 Go 默认 UA 被判为不同浏览器。
	req.Header.Set("User-Agent", browserUserAgent)
	if thirdParty {
		req.Header.Set("Authorization", "Bearer "+token)
	} else {
		req.Header.Set("token", token)
	}
	client, err := adminClient(c)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("管理端 HTTP %d", res.StatusCode)
	}
	var raw json.RawMessage
	if err := json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(&raw); err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var envelope struct{ Code json.RawMessage }
		if err := json.Unmarshal(trimmed, &envelope); err != nil {
			return nil, err
		}
		if route == "/backend/api/networkTest" && rawText(envelope.Code) == "200" {
			return raw, nil
		}
		if len(envelope.Code) > 0 && strings.Trim(string(envelope.Code), `"`) != "0" {
			if route == "/backend/api/old-api" {
				var v struct{ Msg, Message, Errmsg, Info string }
				_ = json.Unmarshal(raw, &v)
				msg := strings.ToLower(v.Msg + v.Message + v.Errmsg + v.Info)
				if strings.Contains(msg, "已存在该账户名") || strings.Contains(msg, "account name already exists") {
					return nil, errDuplicateUser
				}
			}
			return nil, errors.New("管理端返回业务错误")
		}
	}
	return raw, nil
}

func snapshot(ctx context.Context, c config, profile authProfile, dates []string, seen map[string]bool, baseline bool, received map[string]string) ([]string, error) {
	var candidates []string
	unique := map[string]bool{}
	for _, date := range dates {
		data, err := adminPOST(ctx, c, "/backend/api/device/sevenDaySatus", map[string]string{"DeviceId": c.DeviceID, "Date": date})
		if err != nil {
			return nil, err
		}
		var wrapped struct {
			Data *[]struct {
				UUID        string `json:"uuID"`
				Type, Brief string
			}
		}
		if err := json.Unmarshal(data, &wrapped); err != nil {
			return nil, err
		}
		if wrapped.Data == nil {
			return nil, errors.New("七天准入接口未返回时间线")
		}
		for _, entry := range *wrapped.Data {
			if !strings.EqualFold(entry.Type, "Auth") || entry.UUID == "" {
				continue
			}
			if baseline {
				seen[entry.UUID] = true
				continue
			}
			if seen[entry.UUID] || (len(received) > 0 && received[entry.UUID] == "") {
				continue
			}
			var brief authBrief
			if json.Unmarshal([]byte(entry.Brief), &brief) != nil || !brief.matches(profile.Username, profile.Sources) {
				continue
			}
			if !unique[entry.UUID] {
				candidates = append(candidates, entry.UUID)
				unique[entry.UUID] = true
			}
		}
	}
	return candidates, nil
}

// Resolve delayed events against the verified session, independent of arrival order.
func sessionSnapshot(ctx context.Context, c config, p authProfile, dates []string, seen map[string]bool, received map[string]string, authTime string) (string, string, error) {
	if authTime == "" {
		return "", "", errors.New("等待确认本轮认证时间")
	}
	ids, err := snapshot(ctx, c, p, dates, seen, false, received)
	if err != nil {
		return "", "", err
	}
	var chosen, evidence string
	for _, id := range ids {
		detail, err := adminPOST(ctx, c, "/backend/api/device/sevenDayDetails", map[string]string{"DeviceId": c.DeviceID, "UUID": id})
		if err != nil {
			return "", "", err
		}
		var fields map[string]json.RawMessage
		if err = json.Unmarshal(detail, &fields); err != nil {
			return "", "", err
		}
		if !validSnapshot(fields, p) {
			continue
		}
		var status struct{ AuthTime json.RawMessage }
		if raw := fields["AgentStatus"]; len(raw) > 0 {
			if err = json.Unmarshal(raw, &status); err != nil {
				return "", "", err
			}
		}
		stamp := rawText(status.AuthTime)
		// Legacy snapshots without an AuthTime field can only be used if unique.
		if len(status.AuthTime) > 0 && stamp != authTime || len(status.AuthTime) == 0 && len(ids) > 1 {
			continue
		}
		if chosen != "" {
			return "", "", fmt.Errorf("同一会话 %s 有多条匹配快照，无法唯一关联", authTime)
		}
		chosen = id
		evidence = fmt.Sprintf("设备 %s，账号 %s，快照认证时间=%s，UUID=%s，%s", c.DeviceID, p.Username, dash(stamp), id, snapshotAccess(fields, c.SourceIP))
	}
	if chosen == "" {
		return "", "", fmt.Errorf("会话 %s，候选快照 %d 条，未匹配账号和认证时间", authTime, len(ids))
	}
	return chosen, evidence, nil
}

func serverDay(ctx context.Context, r interface {
	run(context.Context, string) ([]byte, error)
}) (string, error) {
	out, err := r.run(ctx, "date +%F")
	day := strings.TrimSpace(string(out))
	if _, dateErr := time.Parse("2006-01-02", day); dateErr != nil {
		return "", errors.New("无法读取 ASM 服务端日期")
	}
	return day, err
}

type options struct {
	Mode, Case, Cases, Expect string
	SyncClock                 bool
}

// execute 是命令行与界面共用的执行入口，返回一份完整报告。
func execute(ctx context.Context, c config, o options) report {
	// 驱动与本机终端名不依赖环境，缺省时先补上，避免浏览器链路因空值直接退化。
	if c.EdgeDriverPath == "" {
		c.EdgeDriverPath = defaultDriverPath()
	}
	if c.TerminalName == "" {
		if hostname, err := os.Hostname(); err == nil {
			c.TerminalName = hostname
		}
	}
	result := report{Mode: o.Mode, Server: c.SSHAddress, Terminal: c.TerminalName, Device: c.DeviceID, Method: o.Case, Started: time.Now().Round(0)}
	switch o.Mode {
	case "all", "sync-clock", "preflight", "observe", "authenticate", "suite", "create-user", "deploy", "check":
		if o.Mode == "sync-clock" || o.SyncClock {
			if !syncTestServer(ctx, c, &result) || o.Mode == "sync-clock" {
				finishCatalog(&result)
				return result
			}
		}
	}
	if c.AdminAccount == "" {
		c.AdminAccount = defaultAdminAccount
	}
	switch o.Mode {
	case "all", "auth-api", "local-api", "local", "scene", "apply-scene", "install", "preflight", "observe", "authenticate", "suite", "deploy", "check", "create-user":
		if password := os.Getenv(c.adminPasswordName()); password != "" && c.managementToken() == "" && !(o.Mode == "create-user" && os.Getenv(c.ClientTokenEnv) != "") {
			token, err := loginASM(ctx, c, password)
			if err != nil {
				result.add("ENV-11", "管理员登录", "BLOCKED", err.Error())
				finishCatalog(&result)
				return result
			}
			c.sessionToken = token
			result.add("ENV-11", "管理员登录", "PASS", "已通过后台登录接口取得本轮会话")
		}
	}
	switch o.Mode {
	case "all":
		result.Server = c.AdminURL
		runAll(ctx, c, &result)
	case "readiness":
		result.Method = ""
		readiness(c, &result)
	case "create-user":
		profile, _ := loadAuthProfile(c, "AUTH-01")
		c.Username = profile.Username
		if profile.PasswordEnv != "" {
			c.LocalUserPasswordEnv = profile.PasswordEnv
		}
		createUser(ctx, c, &result)
	case "driver":
		installDriver(ctx, c, &result)
	case "auth-api", "local-api", "local", "scene", "apply-scene", "install":
		result.Server = c.AdminURL
		runWindows(ctx, c, o.Mode, &result)
	case "deploy":
		deploy(ctx, c, &result)
	case "check":
		terminalCheck(ctx, c, o.Expect, &result)
	case "preflight", "observe", "authenticate", "suite":
		onServer(ctx, c, &result, func(r remote) {
			switch o.Mode {
			case "preflight":
				checkAdmissionBaseline(ctx, r, c, &result)
			case "suite":
				runSuite(ctx, r, c, o.Cases, &result)
			default:
				observe(ctx, r, c, &result, o.Mode == "authenticate")
			}
		})
		localChecks(ctx, c, &result)
	default:
		result.add("ENV-00", "执行模式", "BLOCKED", "模式必须为 readiness、preflight、driver、create-user、authenticate、observe、deploy、check、suite 或 ui")
	}
	finishCatalog(&result)
	return result
}

func exitCode(result report) int {
	for _, s := range result.Steps {
		if s.Status == "FAIL" {
			return 1
		}
	}
	for _, s := range result.Steps {
		if s.Status == "BLOCKED" {
			return 2
		}
	}
	return 0
}

func run() int {
	syncTime := flag.Bool("sync-clock", false, "启动测试前按本机时间校准 ASM 服务器")
	mode := flag.String("mode", "preflight", "all / auth-api / local-api / local / scene / apply-scene / install / sync-clock / readiness / preflight / driver / create-user / authenticate / observe / deploy / check / suite / ui")
	name := flag.String("config", "config.local.json", "配置文件")
	out := flag.String("out", "outputs", "报告目录")
	method := flag.String("case", "AUTH-01", "要执行的认证用例 ID")
	cases := flag.String("cases", "", "suite 模式执行的认证用例，逗号分隔")
	expect := flag.String("expect", "", "check 模式期望的安检结果：pass 或 fail")
	addr := flag.String("addr", "127.0.0.1:17650", "ui 模式监听地址")
	open := flag.Bool("open", true, "ui 模式启动后自动打开浏览器")
	flag.Parse()
	// 双击运行（不带任何参数）时直接进入配置界面。
	if len(os.Args) == 1 {
		*mode = "ui"
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if *mode == "ui" {
		return serveUI(ctx, *addr, *name, *out, *open)
	}
	c, err := readConfig(*name)
	var result report
	if err != nil {
		result = report{Mode: *mode, Started: time.Now().Round(0)}
		result.add("ENV-00", "配置文件", "BLOCKED", err.Error())
	} else {
		result = execute(ctx, c, options{SyncClock: *syncTime, Mode: *mode, Case: *method, Cases: *cases, Expect: *expect})
	}
	if err := writeReport(*out, result); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return exitCode(result)
}

func onServer(ctx context.Context, c config, result *report, next func(remote)) {
	r, err := openRemote(c)
	if err != nil {
		result.add("ENV-01", "SSH 登录", "BLOCKED", err.Error())
		return
	}
	defer r.client.Close()
	result.add("ENV-01", "SSH 登录", "PASS", "SSH 主机密钥经校验")
	if preflight(ctx, r, c, result) {
		next(r)
		if result.has("ENV-12") {
			checkDrift(ctx, r, result)
		}
	}
}

func runSuite(ctx context.Context, r remote, c config, list string, result *report) {
	executeSuite(ctx, list, result, func() error {
		if c.PollSeconds < 1 || c.PollSeconds > 3600 || c.TimeoutSeconds <= c.PollSeconds || c.TimeoutSeconds > 86400 {
			return errors.New("请检查轮询和超时配置")
		}
		wait, cancel := context.WithTimeout(ctx, time.Duration(c.TimeoutSeconds)*time.Second)
		defer cancel()
		return waitForRestriction(wait, time.Duration(c.PollSeconds)*time.Second, func() (bool, error) {
			active, err := currentSession(wait, c)
			if err != nil {
				return false, err
			}
			if active.Allowed || active.AuthTime != "" || active.UserName != "" {
				return false, nil
			}
			policy, err := r.policy(wait, c)
			if err != nil {
				return false, err
			}
			return policy == "DENY" && !terminalProbe(wait, c), nil
		})
	}, func() { observe(ctx, r, c, result, true) })
}

// Do not log another user out or mutate admission policy between tests.
func waitForRestriction(ctx context.Context, interval time.Duration, restricted func() (bool, error)) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	stable := 0
	prompted := false
	for ctx.Err() == nil {
		ok, err := restricted()
		if ctx.Err() != nil {
			break
		}
		if err != nil {
			return err
		}
		if ok {
			stable++
			if stable == 2 {
				return nil
			}
		} else {
			stable = 0
			if !prompted {
				fmt.Fprintln(console, "请在测试终端退出上一账号。等待 ASM 会话结束、testIp 阻断及 TCP 不可达。")
				prompted = true
			}
		}
		if !waitPoll(ctx, ticker) {
			break
		}
	}
	return fmt.Errorf("未连续两次确认退出及恢复受限，%w", ctx.Err())
}

func executeSuite(ctx context.Context, list string, result *report, reset func() error, runCase func()) {
	var cases []string
	seen := map[string]bool{}
	for _, item := range strings.Split(list, ",") {
		id := strings.ToUpper(strings.TrimSpace(item))
		if id == "" {
			continue
		}
		if seen[id] {
			result.add("ENV-00", "用例清单", "BLOCKED", "重复的用例编号 "+id)
			return
		}
		seen[id] = true
		cases = append(cases, id)
	}
	if len(cases) == 0 {
		result.add("ENV-00", "用例清单", "BLOCKED", "请指定认证用例，例如 AUTH-01,AUTH-03,AUTH-16")
		return
	}
	defer func() { result.Case = ""; result.Method = strings.Join(cases, ",") }()
	needReset := false
	stopped := ""
	for _, id := range cases {
		result.Method = id
		result.Case = id
		if ctx.Err() != nil {
			stopped = "批量执行已取消"
		}
		if stopped != "" {
			result.add(id, "未提交认证", "BLOCKED", stopped)
			continue
		}
		if _, supported := loadAuthProfile(config{}, id); !supported {
			result.add(id, "用例", "BLOCKED", "批量执行仅支持 AUTH-01、02、03、04、16")
			continue
		}
		if needReset {
			if err := reset(); err != nil {
				stopped = "上一用例结束后未恢复受限，停止提交后续认证。" + err.Error()
				result.add(id, "认证切换", "BLOCKED", stopped)
				continue
			}
			needReset = false
			result.add("OBS-RESET", "认证切换", "PASS", "连续两次确认原会话结束、源 IP 未放行、testIp 阻断且 TCP 不可达")
		}
		start := len(result.Steps)
		runCase()
		for _, step := range result.Steps[start:] {
			if step.ID == "OBS-SUBMIT" {
				needReset = true
			}
		}
		if !result.has(id) {
			result.add(id, "认证未完成", "BLOCKED", "请查看本用例的前置检查结果")
		}
	}
}

func finishCatalog(r *report) {
	executed := map[string]bool{}
	for _, s := range r.Steps {
		executed[s.ID] = true
	}
	rows, _ := csv.NewReader(strings.NewReader(catalog)).ReadAll()
	for _, row := range rows[1:] {
		if !executed[row[0]] {
			if r.Mode == "all" {
				r.add(row[0], row[2], "BLOCKED", unavailable(row[0], row[6], r))
				continue
			}
			r.Steps = append(r.Steps, step{ID: row[0], Name: row[2], Status: "NOT_RUN", Evidence: "本轮未执行", Time: time.Now().Round(0)})
		}
	}
}

func main() { os.Exit(run()) }
