package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

type ipAccess struct {
	IP     string
	Access bool
}

type deviceStatus struct {
	DeviceID, DevName, ComputerName, OSName, OSVersion string
	IP, AgentVersion                                   string
	InstallClient, Registered, Online                  bool
	CheckDot, CheckText, CheckPolicy, CheckTime        string
	IPs                                                []ipAccess
	SourceIP                                           string
	SourceKnown, SourceAllowed                         bool
	InfoError                                          string
}

type checkItem struct{ InsideName, OutsideName, CheckResult string }

func deviceState(ctx context.Context, c config) (deviceStatus, error) {
	if c.DeviceID == "" {
		return deviceStatus{}, errors.New("需配置 deviceId")
	}
	raw, err := adminPOST(ctx, c, "/backend/api/device/currentStatus", map[string]string{"DeviceId": c.DeviceID})
	if err != nil {
		return deviceStatus{}, err
	}
	var current struct {
		DeviceID      json.RawMessage
		DevName, IP   string
		AgentVersion  string
		InstallClient json.RawMessage
		Registered    json.RawMessage
		CheckResult   struct{ Dot, DotText, PolicyName, CheckTime string }
		IPAccessInfo  []struct {
			IP     string
			Access bool
		}
	}
	if err := json.Unmarshal(raw, &current); err != nil {
		return deviceStatus{}, errors.New("当前状态接口返回格式异常")
	}
	if id := strings.Trim(string(current.DeviceID), `"`); id != c.DeviceID {
		return deviceStatus{}, fmt.Errorf("当前状态接口返回的设备为 %s，与配置的 DeviceID 不一致", id)
	}
	status := deviceStatus{
		DeviceID: c.DeviceID, DevName: current.DevName, IP: current.IP, AgentVersion: current.AgentVersion,
		InstallClient: truthy(current.InstallClient), Registered: truthy(current.Registered),
		CheckDot: current.CheckResult.Dot, CheckText: current.CheckResult.DotText,
		CheckPolicy: current.CheckResult.PolicyName, CheckTime: current.CheckResult.CheckTime,
		SourceIP: c.SourceIP,
	}
	for _, entry := range current.IPAccessInfo {
		status.IPs = append(status.IPs, ipAccess{entry.IP, entry.Access})
		if c.SourceIP != "" && entry.IP == c.SourceIP {
			status.SourceKnown = true
			status.SourceAllowed = entry.Access
		}
	}
	info, err := adminPOST(ctx, c, "/backend/api/device/baseInfo", map[string]string{"DeviceId": c.DeviceID})
	if err != nil {
		status.InfoError = err.Error()
		return status, nil
	}
	var base struct {
		ComputerName, OSName, OSVersion string
		Online                          json.RawMessage
	}
	if err := json.Unmarshal(info, &base); err != nil {
		status.InfoError = "基本信息返回格式异常"
		return status, nil
	}
	status.ComputerName, status.OSName, status.OSVersion = base.ComputerName, base.OSName, base.OSVersion
	status.Online = truthy(base.Online)
	return status, nil
}

func truthy(raw json.RawMessage) bool {
	value := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	return value == "1" || strings.EqualFold(value, "true") || strings.EqualFold(value, "yes")
}

func checkItems(ctx context.Context, c config) ([]checkItem, error) {
	raw, err := adminPOST(ctx, c, "/backend/api/device/safeCheckInfo", map[string]string{"DeviceId": c.DeviceID})
	if err != nil {
		return nil, err
	}
	var items []checkItem
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, errors.New("安检明细返回格式异常")
	}
	return items, nil
}

func (s deviceStatus) describe() string {
	parts := []string{
		fmt.Sprintf("AgentVersion=%s", emptyAs(s.AgentVersion, "空")),
		fmt.Sprintf("已安装=%v", s.InstallClient),
		fmt.Sprintf("在线=%v", s.Online),
	}
	if s.ComputerName != "" || s.OSName != "" {
		parts = append(parts, fmt.Sprintf("终端=%s", emptyAs(s.ComputerName, "--")), fmt.Sprintf("系统=%s", strings.TrimSpace(s.OSName+" "+s.OSVersion)))
	}
	if s.SourceKnown {
		parts = append(parts, fmt.Sprintf("源 IP %s 放行=%v", s.SourceIP, s.SourceAllowed))
	}
	return strings.Join(parts, "，")
}

func emptyAs(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func deploy(ctx context.Context, c config, result *report) {
	status, err := deviceState(ctx, c)
	if err != nil {
		result.add("CLI-01", "客户端部署", "BLOCKED", err.Error())
		return
	}
	verdict, evidence := deployVerdict(status, c.ExpectedAgentVersion)
	result.add("CLI-01", "客户端部署", verdict, evidence)
}

func deployVerdict(status deviceStatus, expected string) (string, string) {
	evidence := status.describe()
	switch {
	case status.AgentVersion == "" || !status.InstallClient:
		return "BLOCKED", "终端未上报小助手安装结果，需先完成实际安装。" + evidence
	case status.InfoError != "":
		return "BLOCKED", "在线状态读取失败。" + status.InfoError + "。" + evidence
	case !status.Online:
		return "FAIL", "小助手已安装但设备不在线。" + evidence
	case expected != "" && !sameVersion(status.AgentVersion, expected):
		return "FAIL", "客户端版本与预期 " + expected + " 不符。" + evidence
	}
	return "PASS", evidence
}

func terminalCheck(ctx context.Context, c config, expect string, result *report) {
	id, want := "", false
	switch strings.ToLower(strings.TrimSpace(expect)) {
	case "pass":
		id, want = "CHK-02", true
	case "fail":
		id, want = "CHK-01", false
	default:
		result.add("CHK-00", "安检用例期望", "BLOCKED", "check 模式需用 -expect pass 或 -expect fail 指定本用例期望的安检结果")
		return
	}
	label := map[string]string{"CHK-01": "安检不合格保持受限", "CHK-02": "修复复检后放行"}[id]
	status, err := deviceState(ctx, c)
	if err != nil {
		result.add(id, label, "BLOCKED", err.Error())
		return
	}
	items, itemErr := checkItems(ctx, c)
	verdict, evidence := checkVerdict(status, items, want, itemErr)
	result.add(id, label, verdict, evidence)
}

func checkVerdict(status deviceStatus, items []checkItem, want bool, itemErr error) (string, string) {
	failing := make([]string, 0, len(items))
	for _, item := range items {
		if !strings.EqualFold(item.CheckResult, "success") && !strings.EqualFold(item.CheckResult, "Yes") {
			failing = append(failing, emptyAs(item.InsideName, item.OutsideName))
		}
	}
	evidence := fmt.Sprintf("安检=%s，策略=%s，时间=%s，明细 %d 项，不通过 %d 项",
		emptyAs(status.CheckText, emptyAs(status.CheckDot, "未知")), emptyAs(status.CheckPolicy, "--"), emptyAs(status.CheckTime, "--"), len(items), len(failing))
	if len(failing) > 0 {
		names := failing
		if len(names) > 3 {
			names = names[:3]
		}
		evidence += "（" + strings.Join(names, "、") + "）"
	}
	if itemErr != nil {
		evidence += "；明细读取失败：" + itemErr.Error()
	}
	expectation := "通过"
	if !want {
		expectation = "不通过"
	}
	if status.CheckDot == "" || status.CheckDot == "no" {
		return "BLOCKED", "终端尚未产生安检结果。" + evidence
	}
	if strings.EqualFold(status.CheckDot, "success") != want {
		return "FAIL", "实测安检结果为 " + status.CheckDot + "，与期望的" + expectation + "不一致。" + evidence
	}
	if itemErr != nil || len(items) == 0 {
		return "BLOCKED", "安检明细不足。" + evidence
	}
	if len(items) > 0 && (len(failing) > 0) != !want {
		return "FAIL", "安检汇总与检查项明细不一致。" + evidence
	}
	if !status.SourceKnown {
		return "BLOCKED", "未找到源 IP 放行记录。" + evidence
	}
	if status.SourceAllowed != want {
		return "FAIL", fmt.Sprintf("源 IP %s 的放行状态为 %v，与期望的%s不一致。", status.SourceIP, status.SourceAllowed, expectation) + evidence
	}
	return "PASS", evidence
}
