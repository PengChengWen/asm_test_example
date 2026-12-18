package main

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed ui.html
var uiPage string

//go:embed config.example.json
var exampleConfig []byte

// uiConfig 是界面使用的扁平视图，SSH 地址拆成主机与端口便于填写。
type uiConfig struct {
	SceneName            string `json:"sceneName"`
	ScenePriority        int    `json:"scenePriority"`
	AdminCAFile          string `json:"adminCaFile"`
	LogoutBeforeAuth     bool   `json:"logoutBeforeAuth"`
	SceneValues          string `json:"sceneValues"`
	AdminAccount         string `json:"adminAccount"`
	AdminURL             string `json:"adminUrl"`
	AdminTokenEnv        string `json:"adminTokenEnv"`
	ExpectedVersion      string `json:"expectedVersion"`
	ExpectedSceneID      string `json:"expectedSceneId"`
	ExpectedDomainIDs    string `json:"expectedDomainIds"`
	ExpectedAgentVersion string `json:"expectedAgentVersion"`
	SSHHost              string `json:"sshHost"`
	SSHPort              int    `json:"sshPort"`
	SSHUser              string `json:"sshUser"`
	SSHKnownHosts        string `json:"sshKnownHosts"`
	PortalURL            string `json:"portalUrl"`
	EdgeDriverPath       string `json:"edgeDriverPath"`
	TerminalName         string `json:"terminalName"`
	DeviceID             string `json:"deviceId"`
	SourceIP             string `json:"sourceIp"`
	TargetIP             string `json:"targetIp"`
	TargetPort           int    `json:"targetPort"`
	Username             string `json:"username"`
	LogDirectory         string `json:"logDirectory"`
	TestIPPath           string `json:"testIpPath"`
	VersionFile          string `json:"versionFile"`
	PollSeconds          int    `json:"pollSeconds"`
	TimeoutSeconds       int    `json:"timeoutSeconds"`
	LocalUser            string `json:"localUser"`
	LocalOption          string `json:"localOption"`
	LocalCreate          bool   `json:"localCreate"`
	LocalUserRole        string `json:"localUserRole"`
	LocalUserDepartment  string `json:"localUserDepartment"`
	RegisterDepartment   string `json:"registerDepartment"`
	RegisterRealName     string `json:"registerRealName"`
	SkipRegisterAudit    bool   `json:"skipRegisterAudit"`
	ADUser               string `json:"adUser"`
	ADLogin              string `json:"adLogin"`
	ADOption             string `json:"adOption"`
	FeishuUser           string `json:"feishuUser"`
	FeishuOption         string `json:"feishuOption"`
	NACLogName           string `json:"nacLogName"`
	TASLogName           string `json:"tasLogName"`
	BrokerLogName        string `json:"brokerLogName"`
}

func splitAddress(address string) (string, int) {
	if strings.TrimSpace(address) == "" {
		return "", 22
	}
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return address, 22
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port <= 0 {
		port = 22
	}
	return host, port
}

func profileOf(c config, id string) authProfile {
	if c.AuthProfiles == nil {
		return authProfile{}
	}
	return c.AuthProfiles[id]
}

func viewOf(c config) uiConfig {
	c = applyDefaults(c)
	host, port := splitAddress(c.SSHAddress)
	local, ad, feishu := profileOf(c, "AUTH-01"), profileOf(c, "AUTH-03"), profileOf(c, "AUTH-16")
	return uiConfig{
		SceneName: c.SceneName, ScenePriority: c.ScenePriority, LogoutBeforeAuth: c.LogoutBeforeAuth, AdminCAFile: c.AdminCAFile, SceneValues: sceneValues(c), AdminAccount: c.AdminAccount, AdminURL: c.AdminURL, AdminTokenEnv: c.AdminTokenEnv,
		ExpectedSceneID: c.ExpectedSceneID, ExpectedDomainIDs: c.ExpectedDomainIDs,
		ExpectedVersion: c.ExpectedVersion, ExpectedAgentVersion: c.ExpectedAgentVersion,
		SSHHost: host, SSHPort: port, SSHUser: c.SSHUser, SSHKnownHosts: c.SSHKnownHosts,
		PortalURL: c.PortalURL, EdgeDriverPath: c.EdgeDriverPath,
		TerminalName: c.TerminalName, DeviceID: c.DeviceID,
		SourceIP: c.SourceIP, TargetIP: c.TargetIP, TargetPort: c.TargetPort,
		Username: c.Username, LogDirectory: c.LogDirectory, TestIPPath: c.TestIPPath,
		VersionFile: c.VersionFile, PollSeconds: c.PollSeconds, TimeoutSeconds: c.TimeoutSeconds,
		LocalUser: local.Username, LocalOption: local.OptionLabel, LocalCreate: local.CreateLocalUser,
		LocalUserRole: c.LocalUserRole, LocalUserDepartment: c.LocalUserDepartment,
		RegisterRealName: c.RegisterRealName, RegisterDepartment: c.RegisterDepartment, SkipRegisterAudit: c.SkipRegisterAudit,
		ADUser: ad.Username, ADLogin: ad.LoginUsername, ADOption: ad.OptionLabel,
		FeishuUser: feishu.Username, FeishuOption: feishu.OptionLabel,
		NACLogName: c.NACLogName, TASLogName: c.TASLogName, BrokerLogName: c.BrokerLogName,
	}
}

// apply 把界面值写回配置。落在同一条用例上的字段（本地、AD 正负向）会同步到该组的两条记录。
func (v uiConfig) apply(c config) config {
	c.SceneName = strings.TrimSpace(v.SceneName)
	c.ScenePriority = v.ScenePriority
	c.AdminAccount = strings.TrimSpace(v.AdminAccount)
	c.AdminCAFile = strings.TrimSpace(v.AdminCAFile)
	c.LogoutBeforeAuth = v.LogoutBeforeAuth
	if v.SceneValues != "" {
		json.Unmarshal([]byte(v.SceneValues), &c.ExpectedScene)
	} else {
		c.ExpectedScene = nil
	}
	c.AdminURL = strings.TrimSpace(v.AdminURL)
	c.ExpectedSceneID = strings.TrimSpace(v.ExpectedSceneID)
	c.ExpectedDomainIDs = strings.TrimSpace(v.ExpectedDomainIDs)
	c.ExpectedVersion = strings.TrimSpace(v.ExpectedVersion)
	c.ExpectedAgentVersion = strings.TrimSpace(v.ExpectedAgentVersion)
	c.SSHUser = strings.TrimSpace(v.SSHUser)
	c.SSHKnownHosts = strings.TrimSpace(v.SSHKnownHosts)
	c.PortalURL = strings.TrimSpace(v.PortalURL)
	c.EdgeDriverPath = strings.TrimSpace(v.EdgeDriverPath)
	c.TerminalName = strings.TrimSpace(v.TerminalName)
	c.DeviceID = strings.TrimSpace(v.DeviceID)
	c.SourceIP = strings.TrimSpace(v.SourceIP)
	c.TargetIP = strings.TrimSpace(v.TargetIP)
	c.Username = strings.TrimSpace(v.Username)
	c.LogDirectory = strings.TrimSpace(v.LogDirectory)
	c.TestIPPath = strings.TrimSpace(v.TestIPPath)
	c.VersionFile = strings.TrimSpace(v.VersionFile)
	c.LocalUserRole = strings.TrimSpace(v.LocalUserRole)
	c.LocalUserDepartment = strings.TrimSpace(v.LocalUserDepartment)
	c.RegisterDepartment = strings.TrimSpace(v.RegisterDepartment)
	c.RegisterRealName = strings.TrimSpace(v.RegisterRealName)
	c.SkipRegisterAudit = v.SkipRegisterAudit
	if name := strings.TrimSpace(v.NACLogName); name != "" {
		c.NACLogName = name
	}
	if name := strings.TrimSpace(v.TASLogName); name != "" {
		c.TASLogName = name
	}
	if name := strings.TrimSpace(v.BrokerLogName); name != "" {
		c.BrokerLogName = name
	}
	if c.AuthProfiles == nil {
		c.AuthProfiles = map[string]authProfile{}
	}
	set := func(id, user, login, option string, create *bool) {
		profile := c.AuthProfiles[id]
		profile.Username = strings.TrimSpace(user)
		profile.LoginUsername = strings.TrimSpace(login)
		profile.OptionLabel = strings.TrimSpace(option)
		if create != nil {
			profile.CreateLocalUser = *create
		}
		c.AuthProfiles[id] = profile
	}
	set("AUTH-01", v.LocalUser, "", v.LocalOption, &v.LocalCreate)
	set("AUTH-02", v.LocalUser, "", v.LocalOption, nil)
	set("AUTH-03", v.ADUser, v.ADLogin, v.ADOption, nil)
	set("AUTH-04", v.ADUser, v.ADLogin, v.ADOption, nil)
	set("AUTH-16", v.FeishuUser, "", v.FeishuOption, nil)
	if host := strings.TrimSpace(v.SSHHost); host != "" {
		port := v.SSHPort
		if port < 1 || port > 65535 {
			port = 22
		}
		c.SSHAddress = net.JoinHostPort(host, strconv.Itoa(port))
	}
	if v.TargetPort > 0 && v.TargetPort < 65536 {
		c.TargetPort = v.TargetPort
	}
	if v.PollSeconds > 0 {
		c.PollSeconds = v.PollSeconds
	}
	if v.TimeoutSeconds > 0 {
		c.TimeoutSeconds = v.TimeoutSeconds
	}
	return c
}

func writeConfig(name string, c config) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(name, data, 0600)
}

// baseConfig 读取现有配置，不存在时用示例配置作为骨架，避免界面保存出残缺文件。
func baseConfig(name string) config {
	if c, err := readConfig(name); err == nil {
		return c
	}
	var c config
	_ = json.Unmarshal(exampleConfig, &c)
	if c.PollSeconds == 0 {
		c.PollSeconds = 5
	}
	if c.TimeoutSeconds == 0 {
		c.TimeoutSeconds = 300
	}
	return c
}

type uiJob struct {
	id string

	mu     sync.Mutex
	lines  []string
	done   bool
	code   int
	dir    string
	url    string
	result report
	err    string
}

func (j *uiJob) Write(p []byte) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, line := range strings.Split(strings.TrimRight(string(p), "\r\n"), "\n") {
		if strings.TrimSpace(line) != "" {
			j.lines = append(j.lines, line)
		}
	}
	return len(p), nil
}

type jobState struct {
	lines  []string
	done   bool
	code   int
	dir    string
	url    string
	result report
	err    string
}

func (j *uiJob) snapshot(from int) jobState {
	j.mu.Lock()
	defer j.mu.Unlock()
	state := jobState{done: j.done, code: j.code, dir: j.dir, url: j.url, result: j.result, err: j.err}
	if from < 0 {
		from = 0
	}
	if from < len(j.lines) {
		state.lines = append([]string(nil), j.lines[from:]...)
	}
	return state
}

type uiServer struct {
	configPath string
	outDir     string

	mu      sync.Mutex
	secrets secrets
	job     *uiJob
}

func newUIServer(configPath, outDir string) *uiServer {
	s := &uiServer{configPath: configPath, outDir: outDir, secrets: loadSecrets(configPath)}
	return s
}

func (s *uiServer) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handlePage)
	mux.HandleFunc("/api/state", s.handleState)
	mux.HandleFunc("/api/config", s.handleConfig)
	mux.HandleFunc("/api/secret/clear", s.handleClearSecret)
	mux.HandleFunc("/api/run", s.handleRun)
	mux.HandleFunc("/api/job", s.handleJobStream)
	mux.HandleFunc("/api/reports", s.handleReports)
	absolute, err := filepath.Abs(s.outDir)
	if err != nil {
		absolute = s.outDir
	}
	mux.Handle("/reports/", http.StripPrefix("/reports/", http.FileServer(http.Dir(absolute))))
	return s.guard(mux)
}

// guard 阻止非本机来源的写操作，避免其他页面跨站提交配置。
func (s *uiServer) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if origin := r.Header.Get("Origin"); origin != "" {
				parsed, err := url.Parse(origin)
				if err != nil || !loopbackHost(parsed.Hostname()) {
					http.Error(w, `{"error":"仅接受本机页面提交"}`, http.StatusForbidden)
					return
				}
			}
			if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				http.Error(w, `{"error":"请求格式必须为 application/json"}`, http.StatusUnsupportedMediaType)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func loopbackHost(host string) bool {
	switch strings.ToLower(host) {
	case "127.0.0.1", "localhost", "::1", "[::1]":
		return true
	}
	return false
}

func (s *uiServer) handlePage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(uiPage))
}

// Only use explicitly provisioned IP pins. Never learn trust from a network response.
func serverPins(configPath string) map[string]string {
	pins := map[string]string{}
	dir := filepath.Join(filepath.Dir(configPath), "certs")
	files, _ := os.ReadDir(dir)
	for _, f := range files {
		host := strings.TrimSuffix(f.Name(), ".pem")
		if f.Type().IsRegular() && host != f.Name() && net.ParseIP(host) != nil {
			pins[host] = filepath.Join(dir, f.Name())
		}
	}
	return pins
}

func syncServer(c *config, before config, pins map[string]string) error {
	host, _ := splitAddress(c.SSHAddress)
	old, _ := splitAddress(before.SSHAddress)
	if net.ParseIP(host) == nil {
		return nil
	}
	changed := old != host
	replace := func(raw *string) error {
		u, err := portalAddress(*raw)
		if err != nil {
			return err
		}
		if u.Hostname() != host {
			changed = true
			if port := u.Port(); port != "" {
				u.Host = net.JoinHostPort(host, port)
			} else if strings.Contains(host, ":") {
				u.Host = "[" + host + "]"
			} else {
				u.Host = host
			}
			*raw = u.String()
		}
		return nil
	}
	if err := replace(&c.AdminURL); err != nil {
		return err
	}
	if err := replace(&c.PortalURL); err != nil {
		return err
	}
	for id, p := range c.AuthProfiles {
		if p.PortalURL != "" {
			if err := replace(&p.PortalURL); err != nil {
				return err
			}
			c.AuthProfiles[id] = p
		}
	}
	if (changed || c.AdminCAFile == "") && c.AdminCAFile == before.AdminCAFile {
		c.AdminCAFile = pins[host]
	}
	return nil
}

func (s *uiServer) handleState(w http.ResponseWriter, r *http.Request) {
	c := baseConfig(s.configPath)
	s.mu.Lock()
	saved := s.secrets.names()
	running := s.job != nil && !s.job.snapshot(0).done
	jobID := ""
	if running {
		jobID = s.job.id
	}
	s.mu.Unlock()
	writeJSON(w, map[string]any{
		"config":     viewOf(c),
		"serverPins": serverPins(s.configPath),
		"secrets": map[string]bool{
			"ASM_ADMIN_PASSWORD":     saved["ASM_ADMIN_PASSWORD"],
			"ASM_SSH_PASSWORD":       saved["ASM_SSH_PASSWORD"],
			"ASM_ADMIN_TOKEN":        saved["ASM_ADMIN_TOKEN"],
			"ASM_TEST_USER_PASSWORD": saved["ASM_TEST_USER_PASSWORD"],
			"ASM_AD_TEST_PASSWORD":   saved["ASM_AD_TEST_PASSWORD"],
		},
		"running": running,
		"jobId":   jobID,
	})
}

type saveRequest struct {
	Config  json.RawMessage   `json:"config"`
	Secrets map[string]string `json:"secrets"`
}

// mergeUIConfig 只覆盖请求里实际出现的字段，未提交的字段沿用原配置，避免半份表单清空已有值。
func mergeUIConfig(base config, raw json.RawMessage) (config, error) {
	if len(raw) == 0 {
		return base, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return base, errors.New("配置字段无法解析：" + err.Error())
	}
	var incoming uiConfig
	if err := json.Unmarshal(raw, &incoming); err != nil {
		return base, errors.New("配置字段无法解析：" + err.Error())
	}
	merged := viewOf(base)
	target, source := reflect.ValueOf(&merged).Elem(), reflect.ValueOf(incoming)
	kind := target.Type()
	for i := 0; i < kind.NumField(); i++ {
		name := kind.Field(i).Tag.Get("json")
		if _, ok := fields[name]; ok {
			target.Field(i).Set(source.Field(i))
		}
	}
	var expected map[string]string
	if merged.SceneValues != "" && json.Unmarshal([]byte(merged.SceneValues), &expected) != nil {
		return base, errors.New("场景预期需填写 JSON 字符串映射")
	}
	base.ExpectedScene = nil
	return merged.apply(base), nil
}

func (s *uiServer) handleConfig(w http.ResponseWriter, r *http.Request) {
	var request saveRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request); err != nil {
		writeError(w, http.StatusBadRequest, "配置内容无法解析："+err.Error())
		return
	}
	before := baseConfig(s.configPath)
	c, err := mergeUIConfig(before, request.Config)
	if err == nil && len(request.Config) > 0 {
		err = syncServer(&c, before, serverPins(s.configPath))
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := writeConfig(s.configPath, c); err != nil {
		writeError(w, http.StatusInternalServerError, "配置写入失败："+err.Error())
		return
	}
	s.mu.Lock()
	allowed := allowedSecretNames(c)
	for name, value := range request.Secrets {
		if !allowed[name] {
			continue
		}
		if strings.TrimSpace(value) == "" {
			continue
		}
		if err := os.Setenv(name, value); err != nil {
			continue
		}
		if err := s.secrets.put(name, value); err != nil {
			s.mu.Unlock()
			writeError(w, http.StatusInternalServerError, "凭据加密失败："+err.Error())
			return
		}
	}
	err = s.secrets.save(s.configPath)
	saved := s.secrets.names()
	s.mu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "凭据保存失败："+err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "secrets": saved, "config": viewOf(c)})
}

func (s *uiServer) handleClearSecret(w http.ResponseWriter, r *http.Request) {
	var payload struct{ Name string }
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&payload); err != nil {
		writeError(w, http.StatusBadRequest, "请求无法解析")
		return
	}
	s.mu.Lock()
	delete(s.secrets, payload.Name)
	err := s.secrets.save(s.configPath)
	s.mu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "凭据删除失败："+err.Error())
		return
	}
	_ = os.Unsetenv(payload.Name)
	writeJSON(w, map[string]any{"ok": true})
}

func allowedSecretNames(c config) map[string]bool {
	names := map[string]bool{}
	for _, name := range []string{c.adminPasswordName(), c.SSHPasswordEnv, c.AdminTokenEnv, c.ClientTokenEnv, c.LocalUserPasswordEnv} {
		if strings.TrimSpace(name) != "" {
			names[name] = true
		}
	}
	for _, profile := range c.AuthProfiles {
		if strings.TrimSpace(profile.PasswordEnv) != "" {
			names[profile.PasswordEnv] = true
		}
	}
	return names
}

type runRequest struct {
	SyncClock bool   `json:"syncClock"`
	Mode      string `json:"mode"`
	Case      string `json:"case"`
	Cases     string `json:"cases"`
	Expect    string `json:"expect"`
}

func (s *uiServer) handleRun(w http.ResponseWriter, r *http.Request) {
	var request runRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request); err != nil {
		writeError(w, http.StatusBadRequest, "请求无法解析")
		return
	}
	request.Mode = strings.TrimSpace(request.Mode)
	switch request.Mode {
	case "all", "apply-scene", "auth-api", "local-api", "local", "scene", "readiness", "preflight", "driver", "install", "deploy", "check", "authenticate", "observe", "suite", "create-user":
	default:
		writeError(w, http.StatusBadRequest, "不支持的模式："+request.Mode)
		return
	}
	s.mu.Lock()
	if s.job != nil && !s.job.snapshot(0).done {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "已有任务正在执行，请等待完成")
		return
	}
	job := &uiJob{id: randomID()}
	s.job = job
	s.mu.Unlock()

	c := baseConfig(s.configPath)
	go func() {
		previous := console
		console = job
		defer func() { console = previous }()

		result := execute(context.Background(), c, options{SyncClock: request.SyncClock, Mode: request.Mode, Case: request.Case, Cases: request.Cases, Expect: request.Expect})
		result.Summary = result.summarize()
		dir, err := writeReportTo(s.outDir, result)
		code := exitCode(result)

		job.mu.Lock()
		job.done = true
		job.code = code
		job.result = result
		if err != nil {
			job.err = err.Error()
		} else {
			job.dir = dir
			job.url = "/reports/" + filepath.Base(dir) + "/report.html"
		}
		job.mu.Unlock()
	}()
	writeJSON(w, map[string]string{"id": job.id})
}

func (s *uiServer) handleJobStream(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	s.mu.Lock()
	job := s.job
	s.mu.Unlock()
	if job == nil || job.id != id {
		writeError(w, http.StatusNotFound, "任务不存在")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "当前连接不支持流式输出")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")

	sent, _ := strconv.Atoi(r.Header.Get("Last-Event-ID"))
	if sent < 0 || sent > len(job.snapshot(0).lines) {
		sent = 0
	}
	heartbeat := time.Now().Add(10 * time.Second)
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		state := job.snapshot(sent)
		for i, line := range state.lines {
			fmt.Fprintf(w, "id: %d\ndata: %s\n\n", sent+i+1, strings.ReplaceAll(line, "\n", " "))
		}
		sent += len(state.lines)
		if time.Now().After(heartbeat) {
			fmt.Fprint(w, ": keep-alive\n\n")
			heartbeat = time.Now().Add(10 * time.Second)
		}
		if state.done {
			payload, _ := json.Marshal(map[string]any{
				"code": state.code, "dir": state.dir, "url": state.url,
				"report": state.result, "error": state.err,
			})
			fmt.Fprintf(w, "event: done\ndata: %s\n\n", payload)
			flusher.Flush()
			return
		}
		flusher.Flush()
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
		}
	}
}

type reportEntry struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	Summary string `json:"summary"`
}

func (s *uiServer) handleReports(w http.ResponseWriter, r *http.Request) {
	entries, err := os.ReadDir(s.outDir)
	if err != nil {
		writeJSON(w, []reportEntry{})
		return
	}
	items := make([]reportEntry, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		file := filepath.Join(s.outDir, entry.Name(), "results.json")
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		var parsed report
		if json.Unmarshal(data, &parsed) != nil {
			continue
		}
		items = append(items, reportEntry{
			Name: entry.Name(),
			URL:  "/reports/" + entry.Name() + "/report.html",
			Summary: fmt.Sprintf("通过 %d · 失败 %d · 阻塞 %d",
				parsed.Summary.Pass, parsed.Summary.Fail, parsed.Summary.Blocked),
		})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Name > items[j].Name })
	if len(items) > 8 {
		items = items[:8]
	}
	writeJSON(w, items)
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}

func randomID() string {
	buffer := make([]byte, 6)
	if _, err := rand.Read(buffer); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return hex.EncodeToString(buffer)
}

func openURL(target string) {
	var command *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		command = exec.Command("rundll32", "url.dll,FileProtocolHandler", target)
	case "darwin":
		command = exec.Command("open", target)
	default:
		command = exec.Command("xdg-open", target)
	}
	if err := command.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "请手动在浏览器打开：", target)
	}
}

func serveUI(ctx context.Context, addr, configPath, outDir string, open bool) int {
	server := newUIServer(configPath, outDir)
	if err := server.secrets.apply(); err != nil {
		fmt.Fprintln(os.Stderr, "已保存的凭据无法解密，请在界面重新录入："+err.Error())
	}
	if _, err := os.Stat(configPath); errors.Is(err, os.ErrNotExist) {
		if err := writeConfig(configPath, baseConfig(configPath)); err != nil {
			fmt.Fprintln(os.Stderr, "无法创建配置文件："+err.Error())
		}
	}

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		listener, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			fmt.Fprintln(os.Stderr, "无法启动界面服务："+err.Error())
			return 2
		}
	}
	address := listener.Addr().String()
	if host, port, err := net.SplitHostPort(address); err == nil && (host == "::" || host == "0.0.0.0") {
		address = net.JoinHostPort("127.0.0.1", port)
	}
	target := "http://" + address + "/"

	httpServer := &http.Server{Handler: server.routes(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdown)
	}()

	fmt.Println("界面已启动：", target)
	fmt.Println("按 Ctrl+C 退出。")
	if open {
		openURL(target)
	}
	if err := httpServer.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, "界面服务异常退出："+err.Error())
		return 2
	}
	return 0
}

func sceneValues(c config) string {
	if c.ExpectedScene == nil {
		return ""
	}
	b, _ := json.Marshal(c.ExpectedScene)
	return string(b)
}
