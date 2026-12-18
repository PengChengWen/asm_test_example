package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDeployVerdict(t *testing.T) {
	base := deviceStatus{DeviceID: "7", AgentVersion: "3.2.1.9", InstallClient: true, Online: true, ComputerName: "WIN11-T1", OSName: "Windows 11"}
	for _, tc := range []struct {
		name    string
		status  deviceStatus
		expect  string
		verdict string
	}{
		{"已安装且在线", base, "3.2.1.9", "PASS"},
		{"未安装小助手", deviceStatus{DeviceID: "7"}, "", "BLOCKED"},
		{"版本不符", base, "3.3.0.1", "FAIL"},
		{"设备离线", func() deviceStatus { s := base; s.Online = false; return s }(), "", "FAIL"},
		{"在线状态未知", func() deviceStatus { s := base; s.InfoError = "服务不可用"; return s }(), "", "BLOCKED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verdict, evidence := deployVerdict(tc.status, tc.expect)
			if verdict != tc.verdict {
				t.Fatalf("verdict = %s, want %s", verdict, tc.verdict)
			}
			if !strings.Contains(evidence, "AgentVersion=") {
				t.Fatalf("evidence lacks version: %s", evidence)
			}
		})
	}
}

func TestCheckVerdict(t *testing.T) {
	failing := []checkItem{{InsideName: "CheckAntivirus", CheckResult: "false"}, {InsideName: "CheckPatch", CheckResult: "success"}}
	passing := []checkItem{{InsideName: "CheckAntivirus", CheckResult: "success"}}
	for _, tc := range []struct {
		name    string
		status  deviceStatus
		items   []checkItem
		want    bool
		verdict string
	}{
		{"不合格命中不通过期望", deviceStatus{CheckDot: "false", CheckText: "安检失败", SourceKnown: true}, failing, false, "PASS"},
		{"合格命中通过期望", deviceStatus{CheckDot: "success", CheckText: "安检通过", SourceKnown: true, SourceAllowed: true}, passing, true, "PASS"},
		{"合格不符合不通过期望", deviceStatus{CheckDot: "success", SourceKnown: true, SourceAllowed: true}, passing, false, "FAIL"},
		{"汇总与明细矛盾", deviceStatus{CheckDot: "success"}, failing, true, "FAIL"},
		{"源 IP 仍受限", deviceStatus{CheckDot: "success", SourceKnown: true, SourceAllowed: false}, passing, true, "FAIL"},
		{"明细为Yes", deviceStatus{CheckDot: "success", SourceKnown: true, SourceAllowed: true}, []checkItem{{CheckResult: "Yes"}}, true, "PASS"},
		{"尚未安检", deviceStatus{CheckDot: "no"}, nil, true, "BLOCKED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verdict, evidence := checkVerdict(tc.status, tc.items, tc.want, nil)
			if verdict != tc.verdict {
				t.Fatalf("verdict = %s, want %s (%s)", verdict, tc.verdict, evidence)
			}
		})
	}
	if verdict, evidence := checkVerdict(deviceStatus{CheckDot: "success"}, passing, true, errors.New("超时")); verdict != "BLOCKED" || !strings.Contains(evidence, "明细读取失败") {
		t.Fatalf("item error must be reported: %s %s", verdict, evidence)
	}
}

func TestVersionHelpers(t *testing.T) {
	if !sameVersion("v3.2.1.9", "3.2.1.9") || sameVersion("3.2.1.9", "3.2.1.10") {
		t.Fatal("client version comparison failed")
	}
	if majorVersion("141.0.3537.85") != "141" {
		t.Fatal("major version extraction failed")
	}
	if truthy([]byte(`"1"`)) != true || truthy([]byte(`0`)) != false || truthy([]byte(`null`)) != false {
		t.Fatal("flag parsing failed")
	}
}

func TestDeviceStateOverAdminAPI(t *testing.T) {
	const current = `{"DeviceID":"7","DevName":"WIN11-T1","IP":"192.0.2.20","AgentVersion":"3.2.1.9","InstallClient":1,"Registered":1,
		"CheckResult":{"dot":"false","dotText":"安检失败","policyName":"规范A","checkTime":"2026-12-14 10:00:00"},
		"IPAccessInfo":[{"IP":"192.0.2.20","access":false,"reason":"阻断"},{"IP":"192.0.2.21","access":true}]}`
	const base = `{"ComputerName":"WIN11-T1","OSName":"Windows 11","OSVersion":"23H2","Online":1}`
	const items = `[{"InsideName":"CheckAntivirus","OutsideName":"杀毒软件","CheckResult":"false"},{"InsideName":"CheckPatch","OutsideName":"补丁","CheckResult":"success"}]`
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/backend/api/device/currentStatus":
			_, _ = w.Write([]byte(current))
		case "/backend/api/device/baseInfo":
			_, _ = w.Write([]byte(base))
		case "/backend/api/device/safeCheckInfo":
			_, _ = w.Write([]byte(items))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	previous := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	defer func() { http.DefaultTransport = previous }()
	t.Setenv("ASM_TEST_TOKEN", "test-token")
	c := config{AdminURL: server.URL, AdminTokenEnv: "ASM_TEST_TOKEN", DeviceID: "7", SourceIP: "192.0.2.20", TargetPort: 445}
	status, err := deviceState(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if status.AgentVersion != "3.2.1.9" || !status.InstallClient || !status.Online || status.CheckDot != "false" {
		t.Fatalf("unexpected device state: %+v", status)
	}
	if !status.SourceKnown || status.SourceAllowed {
		t.Fatalf("source IP access not parsed: %+v", status)
	}
	observed, err := checkItems(context.Background(), c)
	if err != nil || len(observed) != 2 {
		t.Fatalf("items = %d, %v", len(observed), err)
	}
	verdict, evidence := checkVerdict(status, observed, false, nil)
	if verdict != "PASS" {
		t.Fatalf("verdict = %s (%s)", verdict, evidence)
	}
	overall, evidence := deployVerdict(status, "3.2.1.9")
	if overall != "PASS" {
		t.Fatalf("deploy verdict = %s (%s)", overall, evidence)
	}
}
