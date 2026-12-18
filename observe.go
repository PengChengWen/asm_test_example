package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var positiveCases = map[string]string{
	"AUTH-01": "本地用户名密码", "AUTH-03": "AD 域账号密码", "AUTH-05": "AD 单点登录",
	"AUTH-06": "UKey", "AUTH-08": "短信", "AUTH-10": "指纹", "AUTH-12": "用户二维码",
	"AUTH-14": "钉钉", "AUTH-15": "企业微信", "AUTH-16": "飞书",
}

func observe(parent context.Context, r remote, c config, result *report, automate bool) {
	label := positiveCases[result.Method]
	_, negative := negativeCases[result.Method]
	if negative {
		label = negativeCases[result.Method]
	}
	profile, supported := loadAuthProfile(c, result.Method)
	if automate && result.Method == "AUTH-01" && profile.CreateLocalUser {
		prepareLocal(&c, &profile)
	}
	c.Username = profile.Username
	if automate && !supported {
		result.add("OBS-00", "认证配置", "BLOCKED", "浏览器自动化支持 AUTH-01、AUTH-02、AUTH-03、AUTH-04 与 AUTH-16")
		return
	}
	missing := make([]string, 0, 6)
	if _, err := expectedScope(c); err != nil {
		missing = append(missing, err.Error())
	}
	if label == "" {
		missing = append(missing, "认证用例")
	}
	if c.TerminalName == "" {
		missing = append(missing, "terminalName")
	}
	if c.DeviceID == "" {
		missing = append(missing, "deviceId")
	}
	if c.Username == "" {
		missing = append(missing, "测试账号")
	}
	if net.ParseIP(c.SourceIP).To4() == nil {
		missing = append(missing, "sourceIp")
	}
	if net.ParseIP(c.TargetIP).To4() == nil {
		missing = append(missing, "targetIp")
	}
	if c.TargetPort < 1 || c.TargetPort > 65535 {
		missing = append(missing, "targetPort")
	}
	if c.PollSeconds < 1 || c.PollSeconds > 3600 || c.TimeoutSeconds <= c.PollSeconds || c.TimeoutSeconds > 86400 {
		missing = append(missing, "pollSeconds/timeoutSeconds")
	}
	if len(missing) > 0 {
		result.add("OBS-00", "观察配置", "BLOCKED", "请先填写 "+strings.Join(missing, "、"))
		return
	}
	hostname, err := os.Hostname()
	if err != nil {
		result.add("OBS-00", "观察配置", "BLOCKED", "无法读取本机主机名。"+err.Error())
		return
	}
	if !strings.EqualFold(hostname, c.TerminalName) {
		result.add("OBS-00", "观察配置", "BLOCKED", fmt.Sprintf("当前主机名 %s 与配置的终端名 %s 不一致，请在测试终端上运行", hostname, c.TerminalName))
		return
	}
	if !localIP(c.SourceIP) {
		result.add("OBS-00", "观察配置", "BLOCKED", fmt.Sprintf("本机没有 %s 这个地址，请确认接入网卡已绑定配置的源 IP", c.SourceIP))
		return
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(c.TimeoutSeconds)*time.Second)
	defer cancel()
	day, err := serverDay(ctx, r)
	if err != nil {
		result.add("TAS-02", "基线日期", "BLOCKED", err.Error())
		return
	}
	dates := []string{day}
	seen := map[string]bool{}
	if _, err := snapshot(ctx, c, profile, dates, seen, true, nil); err != nil {
		result.add("TAS-02", "时间线基线", "BLOCKED", err.Error())
		return
	}
	policy, err := r.policy(ctx, c)
	if err != nil {
		result.add("NAC-01", "未认证基线", "BLOCKED", err.Error())
		return
	}
	if policy != "DENY" || terminalProbe(ctx, c) {
		result.add("NAC-01", "未认证基线", "FAIL", "策略或终端探测未显示目标受限")
		return
	}
	baselineSession, err := currentSession(ctx, c)
	if err != nil {
		result.add("OBS-00", "终端当前状态接口基线", "BLOCKED", err.Error())
		return
	}
	tas, err := r.cursor(ctx, path.Join(c.LogDirectory, c.TASLogName))
	if err != nil {
		result.add("TAS-01", "TAS 日志基线", "BLOCKED", err.Error())
		return
	}
	broker, err := r.cursor(ctx, path.Join(c.LogDirectory, c.BrokerLogName))
	if err != nil {
		result.add("TAS-01", "EventBroker 日志基线", "BLOCKED", err.Error())
		return
	}
	result.add("OBS-00", "未认证基线", "PASS", "testIp 阻断且指定接入网卡无法连接受控目标")
	if negative {
		if !automate {
			result.add(result.Method, label, "BLOCKED", "负向用例需由浏览器自动提交无效凭据")
			return
		}
		browser, err := authenticatePortal(ctx, c, profile, result.Method, result)
		if err != nil {
			result.add(result.Method, label, "BLOCKED", err.Error())
			return
		}
		defer browser.close()
		result.add("OBS-SUBMIT", "Portal 操作", "PASS", "已提交负向用例")
		runNegative(ctx, r, c, baselineSession, browser.feedback(ctx), result)
		return
	}
	var browser *edge
	if automate {
		var authErr error
		browser, authErr = authenticatePortal(ctx, c, profile, result.Method, result)
		if authErr != nil {
			result.add(result.Method, label, "BLOCKED", authErr.Error())
			return
		}
		defer browser.close()
		result.add("OBS-SUBMIT", "Portal 操作", "PASS", "已发起认证，等待服务端确认")
	} else {
		defer openPortalForOperator(ctx, c, profile)()
		fmt.Fprintf(console, "请在已打开的 Portal 完成 %s 认证，进入应放行阶段后自动继续检查。\n", label)
	}
	if automate && !negative {
		wait, stop := context.WithTimeout(ctx, 60*time.Second)
		var active onlineSession
		err := waitFor(wait, func() error {
			var err error
			active, err = currentSession(wait, c)
			if err != nil {
				return err
			}
			if !active.matches(profile) || active.AuthTime <= baselineSession.AuthTime {
				return fmt.Errorf("未确认本轮新会话")
			}
			return nil
		})
		stop()
		if err != nil {
			result.add("REG-01", "设备注册", "BLOCKED", err.Error())
			return
		}
		if !enrollDevice(ctx, browser, c, profile, active, result) {
			return
		}
	}
	monitorAdmission(ctx, r, c, result, profile, baselineSession, tas, broker, dates, seen, time.Duration(c.PollSeconds)*time.Second)
}

type admissionSource interface {
	run(context.Context, string) ([]byte, error)
	policy(context.Context, config) (string, error)
	cursor(context.Context, string) (logCursor, error)
	next(context.Context, logCursor) (logCursor, string, error)
}

func monitorAdmission(ctx context.Context, r admissionSource, c config, result *report, profile authProfile, baselineSession onlineSession, tas, broker logCursor, dates []string, seen map[string]bool, interval time.Duration) {
	label := positiveCases[result.Method]
	var policy string
	var err error
	var nac logCursor
	var completed cycles
	var t0, authUUID, snapshotEvidence string
	var verifiedAuth onlineSession
	want, _ := expectedScope(c)
	var disconnected <-chan struct{}
	monitoring, stopMonitoring := context.WithCancel(ctx)
	defer stopMonitoring()
	var tasEvents = map[string]string{}
	var acked = map[string]bool{}
	var verifiedCycles, resolvedEventCount int
	var logFailure, snapshotError, lastCheck, previousCheck string
	nextProgress := time.Now().Add(20 * time.Second)
	poll := time.NewTicker(interval)
	defer poll.Stop()
	for ctx.Err() == nil {
		if result.Mode == "all" && !time.Now().Before(nextProgress) {
			fmt.Fprintf(console, "等待准入复核：周期 %d/2，已匹配快照=%t，TAS 事件已确认=%t\n", verifiedCycles, authUUID != "", matchedEvent(authUUID, tasEvents, acked) != "")
			nextProgress = time.Now().Add(20 * time.Second)
		}
		if networkDropped(disconnected) {
			result.add("NAC-02", "周期中连通性", "FAIL", "T0 后指定终端探测失去连通性")
			break
		}
		if next, records, err := r.next(ctx, tas); err == nil {
			tas = next
			for _, line := range strings.Split(records, "\n") {
				if id := receiveAuthEvent(line, c.DeviceID, profile); id != "" {
					tasEvents[id] = eventTime(line)
				}
			}
		} else if logFailure == "" {
			logFailure = err.Error()
		}
		if next, records, err := r.next(ctx, broker); err == nil {
			broker = next
			for _, line := range strings.Split(records, "\n") {
				if id := authAcknowledgement(line); id != "" {
					acked[id] = true
				}
			}
		} else if logFailure == "" {
			logFailure = err.Error()
		}
		if ctx.Err() != nil {
			break
		}
		if authUUID != "" && len(tasEvents) > 0 && tasEvents[authUUID] == "" {
			authUUID = ""
		}
		if verifiedAuth.AuthTime != "" && (authUUID == "" || len(tasEvents) != resolvedEventCount) {
			resolvedEventCount = len(tasEvents)
			if today, err := serverDay(ctx, r); err == nil && today != dates[len(dates)-1] {
				dates = append(dates, today)
			}
			authUUID, snapshotEvidence, err = sessionSnapshot(ctx, c, profile, dates, seen, tasEvents, verifiedAuth.AuthTime)
			if err != nil {
				snapshotError = err.Error()
			} else {
				snapshotError = ""
			}
		}
		if t0 == "" {
			active, sessionErr := currentSession(ctx, c)
			if sessionErr != nil {
				lastCheck = "当前会话读取失败，" + sessionErr.Error()
			} else if active.matches(profile) && active.AuthTime != baselineSession.AuthTime {
				if verifiedAuth.AuthTime == "" {
					verifiedAuth = active
					result.add(result.Method, label, "PASS", "ASM 当前会话匹配本轮身份，AuthType="+active.AuthType+"，AuthTime="+active.AuthTime)
				}
				if active.AuthTime != verifiedAuth.AuthTime {
					result.add("NAC-01", "即时放行", "FAIL", "等待放行期间认证会话发生变化")
					break
				}
				policy, err = r.policy(ctx, c)
				if ctx.Err() != nil {
					break
				}
				if err != nil {
					policy = "UNKNOWN"
				}
				reachable := result.Mode == "all" || terminalProbe(ctx, c)
				if ctx.Err() != nil {
					break
				}
				lastCheck = fmt.Sprintf("testIp=%s，ASM 源 IP 放行=%t，TCP %s → %s:%d 可达=%t", policy, active.Allowed, c.SourceIP, c.TargetIP, c.TargetPort, reachable)
				if result.Mode == "all" {
					lastCheck = fmt.Sprintf("networkTest %s → %s = %s，源 IP 放行=%t", c.SourceIP, c.TargetIP, policy, active.Allowed)
				}
				if err != nil {
					lastCheck += "，" + err.Error()
				}
				if lastCheck != previousCheck {
					fmt.Fprintln(console, lastCheck)
					previousCheck = lastCheck
				}
				if policy == "ALLOW" && reachable && active.Allowed {
					if active.Scope.Scene == "" {
						result.add("NAC-01", "放行后场景核对", "BLOCKED", lastCheck+"，"+active.Scope.String())
						break
					}
					if !active.Scope.matches(want) {
						result.add("NAC-01", "放行后场景核对", "FAIL", lastCheck+"，"+active.Scope.String()+"，预期场景="+dash(want.Scene)+"，预期可访问域="+dash(want.Domains))
						break
					}
					verifiedAuth.Scope = active.Scope
					lastCheck += "，" + active.Scope.String()
					nac, err = r.cursor(ctx, path.Join(c.LogDirectory, c.NACLogName))
					if err != nil {
						result.add("NAC-02", "NAC 周期基线", "BLOCKED", err.Error())
						break
					}
					t0 = time.Now().Format(time.RFC3339)
					if result.Mode != "all" {
						disconnected = watchNetwork(monitoring, c)
					}
					result.add("NAC-01", "即时放行", "PASS", lastCheck+"，T0="+t0)
				}
			} else if verifiedAuth.AuthTime != "" {
				result.add("NAC-01", "即时放行", "FAIL", "等待放行期间原认证会话已失效")
				break
			}
		} else if verifiedCycles < 2 {
			next, records, err := r.next(ctx, nac)
			if err != nil {
				result.add("NAC-02", "周期日志", "BLOCKED", err.Error())
				break
			}
			nac = next
			completed.consume(records)
			if completed.failed {
				result.add("NAC-02", "NAC 周期异常", "FAIL", "观察窗口中有准入批处理报错")
				break
			}
			if len(completed.completed)-verifiedCycles > 1 || (len(completed.completed) > verifiedCycles && completed.start != "") {
				result.add("NAC-02", "周期结束复核", "BLOCKED", "观察到后续批次已经开始，无法单独复核上一轮")
				break
			}
			if len(completed.completed) == verifiedCycles {
				if !checkContinuity(ctx, c, profile, verifiedAuth, result) {
					break
				}
			} else {
				policy, err = r.policy(ctx, c)
				if err != nil {
					result.add("NAC-02", "周期结束复核", "BLOCKED", err.Error())
					break
				}
				if policy != "ALLOW" || (result.Mode != "all" && !terminalProbe(ctx, c)) {
					result.add("NAC-02", "周期结束复核", "FAIL", "周期结束后策略或指定终端可达性异常")
					break
				}
				if !checkContinuity(ctx, c, profile, verifiedAuth, result) {
					break
				}
				if networkDropped(disconnected) {
					result.add("NAC-02", "周期中连通性", "FAIL", "T0 后指定终端探测曾失去连通性")
					break
				}
				verifiedCycles++
				result.add(fmt.Sprintf("OBS-CYCLE-%d", verifiedCycles), "周期结束复核", "PASS", completed.completed[verifiedCycles-1]+"，"+verifiedAuth.Scope.String())
				if verifiedCycles == 2 {
					stopMonitoring()
					disconnected = nil
					result.add("NAC-02", "两轮准入稳定性", "PASS", "两轮自然批处理完成，逐轮复核原认证会话、策略和源 IP 放行状态")
				}
			}
		}
		if verifiedCycles == 2 && result.Mode == "all" && logFailure != "" {
			break
		}
		if verifiedCycles == 2 && matchedEvent(authUUID, tasEvents, acked) != "" {
			break
		}
		if !waitPoll(ctx, poll) {
			break
		}
	}
	if t0 == "" && !result.has("NAC-01") {
		result.add("NAC-01", "即时放行", "BLOCKED", "等待期内未确认放行。"+lastCheck)
	}
	if !result.has("NAC-02") {
		result.add("NAC-02", "两轮准入稳定性", "BLOCKED", fmt.Sprintf("时限内只复核 %d 轮", verifiedCycles))
	}
	if authUUID != "" {
		result.add("TAS-02", "七天准入认证快照", "PASS", snapshotEvidence)
	} else {
		result.add("TAS-02", "七天准入认证快照", "BLOCKED", "未读到可关联的本轮快照。"+snapshotError)
	}
	eventID := matchedEvent(authUUID, tasEvents, acked)
	if eventID == "" || authUUID == "" || logFailure != "" {
		result.add("TAS-01", "TAS 事件消费", "BLOCKED", fmt.Sprintf("候选 TAS 事件 %d 条，快照 UUID=%s，匹配接收=%t，匹配确认=%t。%s%s", len(tasEvents), dash(authUUID), tasEvents[authUUID] != "", acked[authUUID], logFailure, snapshotError))
	} else {
		result.add("TAS-01", "TAS 事件消费", "PASS", "TAS 接收与 EventBroker 确认的事件 ID="+eventID+"，接收时间="+tasEvents[eventID]+"，对应设备和用户有新快照")
	}
	if !result.has(result.Method) {
		result.add(result.Method, label, "BLOCKED", "时限内未取得同时匹配账号、认证来源和终端的本轮认证会话")
	}
}

// The device detail page combines AgentConfig, TBridgeConfig and AgentStatus.
func validSnapshot(fields map[string]json.RawMessage, profile authProfile) bool {
	var state struct{ AuthName string }
	for _, section := range []string{"AgentConfig", "TBridgeConfig", "AgentStatus"} {
		if raw, ok := fields[section]; ok && json.Unmarshal(raw, &state) != nil {
			return false
		}
	}
	return state.AuthName != "" && (strings.EqualFold(state.AuthName, profile.Username) || strings.EqualFold(state.AuthName, profile.SessionUsername))
}

func snapshotAccess(fields map[string]json.RawMessage, ip string) string {
	var state struct {
		IPAccess []struct {
			IP     string
			Access json.RawMessage
		}
	}
	const unknown = "快照未确认指定源 IP 通断"
	for _, section := range []string{"AgentConfig", "TBridgeConfig", "AgentStatus"} {
		if raw, ok := fields[section]; ok && json.Unmarshal(raw, &state) != nil {
			return unknown
		}
	}
	status := ""
	for _, item := range state.IPAccess {
		if item.IP != ip {
			continue
		}
		var value string
		switch strings.Trim(string(item.Access), `"`) {
		case "1", "true":
			value = "放行"
		case "0", "false":
			value = "阻断"
		default:
			return unknown
		}
		if status != "" && status != value {
			return unknown
		}
		status = value
	}
	if status == "" {
		return unknown
	}
	return "认证快照中的 " + ip + " 为" + status
}

func watchNetwork(ctx context.Context, c config) <-chan struct{} {
	failed := make(chan struct{})
	go func() {
		interval := time.Duration(c.PollSeconds) * time.Second
		if interval > 3*time.Second {
			interval = 3 * time.Second
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for waitPoll(ctx, ticker) {
			if !terminalProbe(ctx, c) && ctx.Err() == nil {
				close(failed)
				return
			}
		}
	}()
	return failed
}

func networkDropped(failed <-chan struct{}) bool {
	select {
	case <-failed:
		return true
	default:
		return false
	}
}

func waitPoll(ctx context.Context, poll *time.Ticker) bool {
	select {
	case <-ctx.Done():
		return false
	case <-poll.C:
		return true
	}
}

var protoField = regexp.MustCompile(`(?:^|\s)(id|type|data):\s*("(?:\\.|[^"\\])*")`)

func receiveAuthEvent(line, deviceID string, profile authProfile) string {
	var entry struct{ Msg, Event string }
	if json.Unmarshal([]byte(line), &entry) != nil || entry.Msg != "receive event" {
		return ""
	}
	fields := map[string]string{}
	for _, match := range protoField.FindAllStringSubmatch(entry.Event, -1) {
		fields[match[1]], _ = strconv.Unquote(match[2])
	}
	type eventDevice struct {
		DeviceID  json.RawMessage
		EventType string
		Brief     json.RawMessage
	}
	var records []eventDevice
	if json.Unmarshal([]byte(fields["data"]), &records) != nil {
		var record eventDevice
		if json.Unmarshal([]byte(fields["data"]), &record) != nil {
			return ""
		}
		records = []eventDevice{record}
	}
	for _, record := range records {
		if strings.Trim(string(record.DeviceID), `"`) == deviceID && (strings.EqualFold(record.EventType, "Auth") || strings.EqualFold(fields["type"], "Auth")) {
			var brief authBrief
			if json.Unmarshal(record.Brief, &brief) != nil {
				var raw string
				if json.Unmarshal(record.Brief, &raw) != nil || json.Unmarshal([]byte(raw), &brief) != nil {
					continue
				}
			}
			if brief.matches(profile.Username, profile.Sources) {
				return fields["id"]
			}
		}
	}
	return ""
}

func authAcknowledgement(line string) string {
	var entry struct{ Msg, Subscription, EventID string }
	if json.Unmarshal([]byte(line), &entry) == nil && entry.Msg == "ack" && entry.Subscription == "tasservice" {
		return entry.EventID
	}
	return ""
}

func matchedEvent(snapshotID string, events map[string]string, acked map[string]bool) string {
	if events[snapshotID] != "" && acked[snapshotID] {
		return snapshotID
	}
	return ""
}

func localIP(address string) bool {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, current := range addresses {
		ip, _, err := net.ParseCIDR(current.String())
		if err == nil && ip.Equal(net.ParseIP(address)) {
			return true
		}
	}
	return false
}

func checkContinuity(ctx context.Context, c config, profile authProfile, initial onlineSession, result *report) bool {
	active, err := currentSession(ctx, c)
	return verifyContinuity(active, err, profile, initial, result)
}

func verifyContinuity(active onlineSession, err error, profile authProfile, initial onlineSession, result *report) bool {
	if err != nil {
		result.add("NAC-02", "周期中会话复核", "BLOCKED", "无法确认会话连续性，"+err.Error())
		return false
	}
	if !active.matches(profile) || active.AuthTime != initial.AuthTime || !strings.EqualFold(active.AuthType, initial.AuthType) || !active.Allowed {
		result.add("NAC-02", "周期中会话复核", "FAIL", "原会话的身份、认证来源、认证时间或源 IP 放行状态发生变化")
		return false
	}
	if active.Scope.Scene == "" {
		result.add("NAC-02", "周期中场景核对", "BLOCKED", active.Scope.String())
		return false
	}
	if active.Scope != initial.Scope {
		result.add("NAC-02", "周期中场景核对", "FAIL", "T0 "+initial.Scope.String()+"，当前"+active.Scope.String())
		return false
	}
	return true
}
