package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSecretRoundTrip(t *testing.T) {
	const password = "p@ss word-测试"
	sealed, err := sealSecret(password)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sealed, "p@ss") || strings.Contains(sealed, password) {
		t.Fatalf("密文不应包含明文：%s", sealed)
	}
	plain, err := openSecret(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if plain != password {
		t.Fatalf("解密结果 = %q", plain)
	}
}

func TestSecretsFileIsNotPlaintext(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.local.json")
	s := secrets{}
	if err := s.put("ASM_SSH_PASSWORD", "t0p-secret"); err != nil {
		t.Fatal(err)
	}
	if err := s.save(configPath); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "secrets.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("t0p-secret")) {
		t.Fatal("secrets.json 中出现了明文密码")
	}
	reloaded := loadSecrets(configPath)
	if !reloaded.names()["ASM_SSH_PASSWORD"] {
		t.Fatal("重新加载后未识别到已保存的凭据")
	}
	if err := reloaded.apply(); err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv("ASM_SSH_PASSWORD"); got != "t0p-secret" {
		t.Fatalf("环境变量注入结果 = %q", got)
	}
	os.Unsetenv("ASM_SSH_PASSWORD")
}

func TestConfigEndpointSplitsAddressAndSavesSecret(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.local.json")
	if err := os.WriteFile(configPath, exampleConfig, 0600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(newUIServer(configPath, filepath.Join(dir, "outputs")).routes())
	defer server.Close()

	body := `{"config":{"sshHost":"10.1.2.3","sshPort":2222,"sshUser":"admin","terminalName":"WIN-TEST","expectedSceneId":"3","expectedDomainIds":"6,0"},` +
		`"secrets":{"ASM_SSH_PASSWORD":"pw-from-ui"}}`
	response := postJSON(t, server.URL+"/api/config", body, "")
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("状态码 = %d", response.StatusCode)
	}
	saved, err := readConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if saved.SSHAddress != "10.1.2.3:2222" || saved.SSHUser != "admin" || saved.TerminalName != "WIN-TEST" {
		t.Fatalf("保存结果不符：%+v", saved)
	}
	view := viewOf(saved)
	if view.ExpectedSceneID != "3" || view.ExpectedDomainIDs != "6,0" {
		t.Fatal("场景与域配置未从磁盘读回")
	}
	if saved.AdminURL == "" {
		t.Fatal("界面未填写的既有字段被清空了")
	}
	if os.Getenv("ASM_SSH_PASSWORD") != "pw-from-ui" {
		t.Fatal("密码未注入环境变量")
	}
	os.Unsetenv("ASM_SSH_PASSWORD")

	data, err := os.ReadFile(filepath.Join(dir, "secrets.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("pw-from-ui")) {
		t.Fatal("secrets.json 中出现了明文密码")
	}
}

func TestUIRejectsForeignOriginAndBadContentType(t *testing.T) {
	dir := t.TempDir()
	server := httptest.NewServer(newUIServer(filepath.Join(dir, "config.local.json"), filepath.Join(dir, "outputs")).routes())
	defer server.Close()

	response := postJSON(t, server.URL+"/api/config", `{"config":{}}`, "http://evil.example")
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("跨站来源状态码 = %d", response.StatusCode)
	}

	request, err := http.NewRequest(http.MethodPost, server.URL+"/api/config", strings.NewReader(`{"config":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "text/plain")
	response, err = http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("错误内容类型状态码 = %d", response.StatusCode)
	}
}

func TestRunEndpointStreamsResultAndWritesReport(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.local.json")
	c := baseConfig(configPath)
	c.SSHAddress = ""
	c.SSHUser = ""
	c.DeviceID = ""
	if err := writeConfig(configPath, c); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "outputs")
	server := httptest.NewServer(newUIServer(configPath, out).routes())
	defer server.Close()

	response := postJSON(t, server.URL+"/api/run", `{"mode":"preflight"}`, "")
	var created struct{ ID string }
	if err := json.NewDecoder(response.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if created.ID == "" {
		t.Fatal("未返回任务 ID")
	}

	stream, err := http.Get(server.URL + "/api/job?id=" + created.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()

	var done string
	scanner := bufio.NewScanner(stream.Body)
	deadline := time.Now().Add(20 * time.Second)
	for scanner.Scan() && time.Now().Before(deadline) {
		line := scanner.Text()
		if strings.HasPrefix(line, "data: ") && strings.Contains(line, `"code"`) {
			done = strings.TrimPrefix(line, "data: ")
		}
	}
	if done == "" {
		t.Fatal("未收到完成事件")
	}
	var payload struct {
		Code   int
		URL    string
		Report report
		Error  string
	}
	if err := json.Unmarshal([]byte(done), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Error != "" {
		t.Fatalf("执行报错：%s", payload.Error)
	}
	if payload.Code != 2 {
		t.Fatalf("缺少 SSH 配置时应为阻塞，实际 code = %d", payload.Code)
	}
	if len(payload.Report.Steps) == 0 || payload.Report.Steps[0].Status != "BLOCKED" {
		t.Fatalf("报告缺少阻塞项：%+v", payload.Report.Steps)
	}
	reportFile := filepath.Join(out, strings.TrimSuffix(strings.TrimPrefix(payload.URL, "/reports/"), "/report.html"), "report.html")
	if _, err := os.Stat(reportFile); err != nil {
		t.Fatalf("报告未落盘：%v", err)
	}
}

func postJSON(t *testing.T, target, body, origin string) *http.Response {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	if origin != "" {
		request.Header.Set("Origin", origin)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func TestAuthProfilesSyncFromUI(t *testing.T) {
	base := baseConfig(filepath.Join(t.TempDir(), "config.local.json"))
	raw := json.RawMessage(`{"localUser":"asmtest-a","localOption":"用户名密码","localCreate":true,` +
		`"adUser":"CORP\\tester","adLogin":"tester@corp.example","adOption":"AD域","feishuUser":"fs-1",` +
		`"localUserRole":"研发","localUserDepartment":"集团/研发部","nacLogName":"nac.log","tasLogName":"tas.log"}`)
	merged, err := mergeUIConfig(base, raw)
	if err != nil {
		t.Fatal(err)
	}
	local := merged.AuthProfiles["AUTH-01"]
	if local.Username != "asmtest-a" || !local.CreateLocalUser || local.OptionLabel != "用户名密码" {
		t.Fatalf("AUTH-01 未同步：%+v", local)
	}
	if negative := merged.AuthProfiles["AUTH-02"]; negative.Username != "asmtest-a" || negative.CreateLocalUser {
		t.Fatalf("AUTH-02 不应继承创建开关：%+v", negative)
	}
	ad := merged.AuthProfiles["AUTH-03"]
	if ad.Username != `CORP\tester` || ad.LoginUsername != "tester@corp.example" || ad.OptionLabel != "AD域" {
		t.Fatalf("AUTH-03 未同步：%+v", ad)
	}
	if other := merged.AuthProfiles["AUTH-04"]; other.LoginUsername != ad.LoginUsername {
		t.Fatalf("AUTH-04 未同步：%+v", other)
	}
	if merged.AuthProfiles["AUTH-16"].Username != "fs-1" {
		t.Fatalf("AUTH-16 未同步：%+v", merged.AuthProfiles["AUTH-16"])
	}
	if merged.LocalUserRole != "研发" || merged.LocalUserDepartment != "集团/研发部" {
		t.Fatalf("本地账号角色或部门未保存：%+v", merged)
	}
	if merged.NACLogName != "nac.log" || merged.TASLogName != "tas.log" {
		t.Fatalf("日志文件名未保存：%+v", merged)
	}
	if merged.AuthProfiles["AUTH-01"].PasswordEnv != "ASM_TEST_USER_PASSWORD" {
		t.Fatal("密码环境变量名被覆盖")
	}
	view := viewOf(merged)
	if view.LocalUser != "asmtest-a" || view.ADLogin != "tester@corp.example" || !view.LocalCreate {
		t.Fatalf("视图回读不一致：%+v", view)
	}
}

func TestSwitchServer(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "certs"), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "certs", "192.0.2.2.pem")
	if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	pins := serverPins(filepath.Join(dir, "config.local.json"))
	c := config{SSHAddress: "192.0.2.1:22", AdminURL: "https://192.0.2.1:8443", PortalURL: "http://192.0.2.1:81/access/?x=a%2Fb", AdminCAFile: "old.pem", AuthProfiles: map[string]authProfile{"AUTH-03": {PortalURL: "https://192.0.2.1/login"}}}
	old := c
	c.SSHAddress = "192.0.2.2:22"
	if err := syncServer(&c, old, pins); err != nil {
		t.Fatal(err)
	}
	if c.AdminCAFile != path || c.AdminURL != "https://192.0.2.2:8443" || c.PortalURL != "http://192.0.2.2:81/access/?x=a%2Fb" || c.AuthProfiles["AUTH-03"].PortalURL != "https://192.0.2.2/login" {
		t.Fatal("incomplete server switch")
	}
	old = c
	c.SSHAddress = "192.0.2.3:22"
	if err := syncServer(&c, old, pins); err != nil || c.AdminCAFile != "" {
		t.Fatal("retained stale pin", err)
	}
}
