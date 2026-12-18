package main

import (
	"context"
	"fmt"
	"os"
	"path"
	"strings"
	"testing"
	"time"
)

func TestAssistedLocal(t *testing.T) {
	name := os.Getenv("ASM_ASSISTED_USER")
	if name == "" || os.Getenv("ASM_ASSISTED_RUN") != "1" {
		t.Skip("手工登录后跟踪指定测试用户")
	}
	if !testAccount.MatchString(name) {
		t.Fatal("仅允许测试账号")
	}
	c, err := readConfig("config.local.json")
	if err != nil {
		t.Fatal(err)
	}
	host, hostErr := os.Hostname()
	if hostErr != nil || !strings.EqualFold(host, c.TerminalName) || c.TargetPort < 1 || c.TargetPort > 65535 || c.TimeoutSeconds < 1 {
		t.Fatal("终端或探测配置不符合要求")
	}
	if !localIP(c.SourceIP) || c.DeviceID == "" || c.TargetIP == "" {
		t.Fatal("请检查终端配置")
	}
	r, err := openRemote(c)
	if err != nil {
		t.Fatal(err)
	}
	defer r.client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(c.TimeoutSeconds)*time.Second)
	defer cancel()
	result := report{Mode: "assisted", Server: c.SSHAddress, Terminal: c.TerminalName, Device: c.DeviceID, Method: "AUTH-01", Started: time.Now()}
	defer func() {
		finishCatalog(&result)
		if err := writeReport("outputs/assisted", result); err != nil {
			t.Error(err)
		}
		if exitCode(result) != 0 {
			t.Error("有未通过或待独立验证的项目")
		}
	}()
	if !preflight(ctx, r, c, &result) {
		return
	}
	checkAdmissionBaseline(ctx, r, c, &result)
	if !result.has("ENV-10") || result.Steps[len(result.Steps)-1].Status != "PASS" {
		return
	}
	profile, _ := loadAuthProfile(c, "AUTH-01")
	profile.Username = name
	cursor := func(file string) logCursor {
		x, e := r.cursor(ctx, path.Join(c.LogDirectory, file))
		if e != nil {
			t.Fatal(e)
		}
		return x
	}
	tas, broker, nac := cursor(c.TASLogName), cursor(c.BrokerLogName), cursor(c.NACLogName)
	read := func(cur *logCursor) string {
		next, lines, e := r.next(ctx, *cur)
		if e != nil {
			t.Fatal(e)
		}
		*cur = next
		return lines
	}
	ack := map[string]bool{}
	id := ""
	var batches cycles
	var prev string
	count := 0
	fmt.Println("已记录日志起点，请在 Portal 登录", name)
	tick := time.NewTicker(4 * time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		for _, line := range strings.Split(read(&tas), "\n") {
			if event := receiveAuthEvent(line, c.DeviceID, profile); event != "" && id == "" {
				id = event
				nac = cursor(c.NACLogName)
				result.add("AUTH-01", "本地身份事件", "PASS", name+"，设备 "+c.DeviceID+"，来源为本地，"+eventTime(line))
			}
		}
		for _, line := range strings.Split(read(&broker), "\n") {
			if event := authAcknowledgement(line); event != "" {
				ack[event] = true
			}
		}
		if id != "" && ack[id] && !result.has("OBS-ACK") {
			result.add("OBS-ACK", "TAS 接收与消费确认", "PASS", "事件 ID="+id)
		}
		policy, e := r.policy(ctx, c)
		if e != nil {
			t.Fatal(e)
		}
		tcp := terminalProbe(ctx, c)
		state := fmt.Sprintf("testIp=%s，%s → %s:%d TCP=%t", policy, c.SourceIP, c.TargetIP, c.TargetPort, tcp)
		if state != prev {
			fmt.Println(state)
			prev = state
		}
		if id != "" {
			if !result.has("NAC-01") && policy == "ALLOW" && tcp {
				result.add("NAC-01", "即时放行", "PASS", state)
				nac = cursor(c.NACLogName)
				batches = cycles{}
				count = 0
			}
			if result.has("NAC-01") && (policy != "ALLOW" || !tcp) {
				result.add("NAC-02", "期间连通性", "FAIL", state)
				break
			}
			batches.consume(read(&nac))
			if batches.failed {
				result.add("NAC-02", "NAC 异常", "FAIL", "批处理报错")
				break
			}
			if len(batches.completed) > count {
				if len(batches.completed) != count+1 {
					result.add("NAC-02", "周期", "BLOCKED", "批次无法逐轮复核")
					break
				}
				count++
				result.add(fmt.Sprintf("OBS-BATCH-%d", count), "认证事件后自然周期", "PASS", batches.completed[count-1]+"，"+state)
				if count == 2 {
					break
				}
			}
		}
		if !waitPoll(ctx, tick) {
			break
		}
	}
	if id == "" {
		result.add("AUTH-01", "本地认证", "BLOCKED", "未收到指定身份事件")
	}
	if !result.has("NAC-01") {
		result.add("NAC-01", "即时放行", "BLOCKED", "尚未观察到放行，"+prev)
	}
	if !result.has("NAC-02") {
		result.add("NAC-02", "放行后两轮会话稳定性", "BLOCKED", "需确认已放行及原会话，认证事件后批次仅作诊断")
	}
	result.add("TAS-02", "七天快照", "BLOCKED", "需在已登录后台复核")
	result.add("TAS-01", "TAS 持久化", "BLOCKED", "需结合七天快照核对")
}
