package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/text/encoding/simplifiedchinese"
)

func TestPolicyRejectsAmbiguousOutput(t *testing.T) {
	encoded, err := simplifiedchinese.GB18030.NewEncoder().String("禁止 192.0.2.2 访问 192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	refused, err := simplifiedchinese.GB18030.NewEncoder().String("拒绝访问.\t原因: IP包分类28(IPv4拒绝的数据包).")
	if err != nil {
		t.Fatal(err)
	}
	allowed, err := simplifiedchinese.GB18030.NewEncoder().String("允许访问.\t原因: IP包分类7(IPv4例外服务器).")
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []struct{ output, want string }{
		{"允许 192.0.2.2 访问 192.0.2.10", "ALLOW"}, {encoded, "DENY"}, {refused, "DENY"}, {allowed, "ALLOW"},
		{"禁止\n允许", ""}, {"", ""},
	} {
		got, err := classifyPolicy(input.output)
		if got != input.want || (err != nil) != (input.want == "") {
			t.Errorf("policy = %q, %v; want %q", got, err, input.want)
		}
	}
}

func TestCyclesRequireCompleteHealthyBatch(t *testing.T) {
	var observed cycles
	observed.consume("CalculateAll Done\nCalculateAll Start\n\tERROR\tSQL failed\nCalculateAll Done\nCalculateAll Start\n")
	if len(observed.completed) != 0 {
		t.Fatal("counted an old, failed or incomplete cycle")
	}
	if !observed.failed {
		t.Fatal("a failed batch must be reported")
	}
	observed.consume("CalculateAll Done\nCalculateAll Start\nCalculateAll Done")
	if len(observed.completed) != 2 {
		t.Fatalf("completed = %d, want 2", len(observed.completed))
	}
}

func TestCycleCorrelation(t *testing.T) {
	var observed cycles
	const start = `{"msg":"CalculateAll Start","traceid":"current"}`
	const done = `{"msg":"CalculateAll Done","traceid":"current"}`
	observed.consume(start + "\n" + `{"level":"error","traceid":"unrelated"}` + "\n" + `{"msg":"CalculateAll Done","traceid":"old"}`)
	if observed.failed || len(observed.completed) != 0 {
		t.Fatal("paired different traces")
	}
	observed.consume(done + "\n" + start + "\n" + done)
	if observed.failed || len(observed.completed) != 1 {
		t.Fatal("duplicate batch counted")
	}
	observed.consume(`{"msg":"CalculateAll Start","traceid":"second"}
{"level": "ERROR","traceid":"second"}
{"msg":"CalculateAll Done","traceid":"second"}`)
	if !observed.failed || len(observed.completed) != 1 {
		t.Fatal("failed batch counted")
	}
}

func TestSnapshotIdentity(t *testing.T) {
	profile := authProfile{Username: "domain-user", SessionUsername: "mapped-user"}
	for _, tc := range []struct {
		body  string
		valid bool
	}{
		{`{"AgentStatus":{"AuthName":"mapped-user"}}`, true},
		{`{"AgentConfig":{"AuthName":"domain-user"}}`, true},
		{`{"AgentStatus":{"AuthName":"other"}}`, false},
		{`{"msg":"no snapshot"}`, false},
	} {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(tc.body), &fields); err != nil {
			t.Fatal(err)
		}
		if validSnapshot(fields, profile) != tc.valid {
			t.Error(tc.body)
		}
	}
}

func TestNoLocalFallbackForExternalIdentity(t *testing.T) {
	for _, id := range []string{"AUTH-03", "AUTH-04", "AUTH-16"} {
		profile, _ := loadAuthProfile(config{Username: "local-only"}, id)
		if profile.Username != "" {
			t.Fatalf("%s used local identity", id)
		}
	}
}

func TestCorrelateTASWithBroker(t *testing.T) {
	tas, err := json.Marshal(map[string]string{
		"msg":   "receive event",
		"event": `id:"test-event-1" type:"Auth" data:"[{\"DeviceID\":123,\"Brief\":{\"UserName\":\"test-user\",\"Source\":\"AuthAdDomain\"}}]" ack_id:"test-ack-1"`,
	})
	if err != nil {
		t.Fatal(err)
	}
	ad := authProfile{Username: "test-user", Sources: []string{"AuthAdDomain"}}
	id := receiveAuthEvent(string(tas), "123", ad)
	if id != "test-event-1" || receiveAuthEvent(string(tas), "12", ad) != "" {
		t.Fatal("TAS device match failed")
	}
	ad.Sources = []string{"AuthUser"}
	if receiveAuthEvent(string(tas), "123", ad) != "" {
		t.Fatal("local auth matched an AD event")
	}
	ack := authAcknowledgement(`{"msg":"ack","subscription":"tasservice","eventId":"test-event-1"}`)
	if matchedEvent(id, map[string]string{id: "2026-01-01"}, map[string]bool{ack: true}) != id {
		t.Fatal("TAS ACK match failed")
	}
	if matchedEvent("old-event", map[string]string{id: "now"}, map[string]bool{ack: true}) != "" {
		t.Fatal("acknowledged a different snapshot")
	}
	if authAcknowledgement(`{"msg":"ack","subscription":"unrelated","eventId":"test-event-1"}`) != "" {
		t.Fatal("matched unrelated subscriber")
	}
}

func TestExampleConfiguration(t *testing.T) {
	c, err := readConfig("config.example.json")
	if err != nil || c.SSHAddress == "" || c.TestIPPath == "" || c.AdminURL == "" || c.TimeoutSeconds <= c.PollSeconds {
		t.Fatalf("invalid configuration: %v", err)
	}
	if _, ok := c.AuthProfiles["AUTH-02"]; !ok {
		t.Fatal("negative case AUTH-02 must be configurable")
	}
}

func TestReportScopesResultsByCase(t *testing.T) {
	result := report{Mode: "suite", Case: "AUTH-01"}
	result.add("OBS-00", "未认证基线", "PASS", "基线")
	result.Case = "AUTH-03"
	result.add("NAC-01", "即时放行", "FAIL", "未放行")
	if !result.has("NAC-01") {
		t.Fatal("当前用例的结果应可查到")
	}
	result.Case = "AUTH-16"
	if result.has("NAC-01") {
		t.Fatal("前一个用例的结果不能被当前用例复用")
	}
	result.add("AUTH-16", "飞书认证", "PASS", "成功")
	if !result.has("AUTH-16") {
		t.Fatal("用例自身结果应可查到")
	}
}

func TestWriteReportSummary(t *testing.T) {
	root := t.TempDir()
	result := report{Mode: "check", Server: "172.20.29.126", Terminal: "WIN11-T1", Device: "7", Method: "CHK-02", Started: time.Now()}
	result.Case = "CHK-02"
	result.add("ENV-01", "SSH 登录", "PASS", "SSH 主机密钥经校验")
	result.add("CHK-02", "修复复检后放行", "FAIL", "汇总与明细不一致")
	if err := writeReport(root, result); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected one report directory: %v", err)
	}
	dir := filepath.Join(root, entries[0].Name())
	data, err := os.ReadFile(filepath.Join(dir, "results.json"))
	if err != nil {
		t.Fatal(err)
	}
	var decoded report
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Summary.Pass != 1 || decoded.Summary.Fail != 1 || decoded.Summary.Blocked != 0 {
		t.Fatalf("summary = %+v", decoded.Summary)
	}
	page, err := os.ReadFile(filepath.Join(dir, "report.html"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"CHK-02", "失败", "WIN11-T1"} {
		if !strings.Contains(string(page), want) {
			t.Fatalf("report.html missing %q", want)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "cases.csv")); err != nil {
		t.Fatal("report must ship the case catalog")
	}
}

func TestReportRendersCaseColumn(t *testing.T) {
	root := t.TempDir()
	result := report{Mode: "suite", Server: "172.20.29.126:22", Terminal: "WIN10-T2", Device: "9", Method: "AUTH-03", Started: time.Now().Round(0)}
	result.Case = "AUTH-01"
	result.add("OBS-00", "未认证基线", "PASS", "基线")
	result.Case = "AUTH-03"
	result.add("AUTH-03", "AD 域账号密码", "PASS", "身份来源匹配")
	if err := writeReport(root, result); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected one report directory: %v", err)
	}
	page, err := os.ReadFile(filepath.Join(root, entries[0].Name(), "report.html"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<td>AUTH-01</td>", "<td>AUTH-03</td>", "WIN10-T2"} {
		if !strings.Contains(string(page), want) {
			t.Fatalf("report.html missing %q", want)
		}
	}
}

func TestReadinessThreeMethods(t *testing.T) {
	t.Setenv("TEST_LOCAL_SECRET", "sentinel-never-report")
	c := config{Username: "local", PortalURL: "https://example.test", AuthProfiles: map[string]authProfile{
		"AUTH-01": {OptionLabel: "local", PasswordEnv: "TEST_LOCAL_SECRET"},
		"AUTH-03": {OptionLabel: "ad", LoginUsername: "domain-login"},
		"AUTH-16": {OptionLabel: "feishu", Username: "external"},
	}}
	var r report
	readiness(c, &r)
	if len(r.Steps) != 5 || r.Steps[2].Status != "PASS" || r.Steps[3].Status != "BLOCKED" || !strings.Contains(r.Steps[3].Evidence, "username") || !strings.Contains(r.Steps[3].Evidence, "passwordEnv") || r.Steps[4].Status != "PASS" {
		t.Fatal(r.Steps)
	}
	data, _ := json.Marshal(r)
	if strings.Contains(string(data), "sentinel-never-report") {
		t.Fatal("secret printed")
	}
}

func TestCycleSessionSampling(t *testing.T) {
	p := authProfile{SessionUsername: "tester", Sources: []string{"AuthUser", "AuthLocalhost"}}
	first := onlineSession{admissionScope{"3", "[6]"}, "tester", "User", "1", true}
	for _, tc := range []struct {
		s    onlineSession
		err  error
		want string
	}{
		{first, nil, ""},
		{onlineSession{admissionScope{"3", "[6]"}, "tester", "User", "1", false}, nil, "FAIL"},
		{onlineSession{admissionScope{"3", "[6]"}, "tester", "User", "2", true}, nil, "FAIL"},
		{onlineSession{admissionScope{"3", "[6]"}, "tester", "Localhost", "1", true}, nil, "FAIL"},
		{onlineSession{admissionScope{"3", "[6]"}, "other", "User", "1", true}, nil, "FAIL"},
		{onlineSession{}, os.ErrDeadlineExceeded, "BLOCKED"},
	} {
		var r report
		ok := verifyContinuity(tc.s, tc.err, p, first, &r)
		if ok != (tc.want == "") || !ok && (len(r.Steps) != 1 || r.Steps[0].Status != tc.want) {
			t.Fatal(tc, r.Steps)
		}
	}
}

func TestBatchTransitions(t *testing.T) {
	for _, fail := range []bool{false, true} {
		var r report
		var log []string
		executeSuite(context.Background(), "auth-01, AUTH-03,AUTH-16", &r, func() error {
			log = append(log, "reset")
			if fail {
				return os.ErrDeadlineExceeded
			}
			return nil
		}, func() {
			log = append(log, r.Method)
			r.add("OBS-SUBMIT", "portal", "PASS", "")
			r.add(r.Method, "auth", "PASS", "")
		})
		want := "AUTH-01,reset,AUTH-03,reset,AUTH-16"
		if fail {
			want = "AUTH-01,reset"
			if r.summarize().Blocked != 2 {
				t.Fatal(r.Steps)
			}
		}
		if strings.Join(log, ",") != want || r.Case != "" || r.Method != "AUTH-01,AUTH-03,AUTH-16" {
			t.Fatal(log, r)
		}
	}
}
func TestRestrictionRequiresConsecutiveSamples(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	n := 0
	err := waitForRestriction(ctx, time.Millisecond, func() (bool, error) { n++; return n != 2, nil })
	if err != nil || n != 4 {
		t.Fatal(n, err)
	}
	cancel()
	if err := waitForRestriction(ctx, time.Millisecond, func() (bool, error) { t.Fatal("polled after cancel"); return true, nil }); err == nil {
		t.Fatal("cancel accepted")
	}
}
func TestUnknownSourceDoesNotMeanRestricted(t *testing.T) {
	c := config{DeviceID: "5", SourceIP: "192.0.2.1"}
	for _, ip := range []string{`[]`, `[{"IP":"192.0.2.2","Access":false}]`, `[{"IP":"192.0.2.1"}]`, `[{"IP":"192.0.2.1","Access":false},{"IP":"192.0.2.1","Access":true}]`} {
		if _, err := decodeSession([]byte(`{"DeviceID":5,"IPAccessInfo":`+ip+`}`), c); err == nil {
			t.Fatal(ip)
		}
	}
	s, err := decodeSession([]byte(`{"DeviceID":5,"IPAccessInfo":[{"IP":"192.0.2.1","Access":false}]}`), c)
	if err != nil || s.Allowed {
		t.Fatal(s, err)
	}
}
