package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path"
	"strings"
	"time"
)

type apiMonitor struct{ remote }

func (apiMonitor) policy(ctx context.Context, c config) (string, error) { return networkPolicy(ctx, c) }

func passed(r *report, id string) bool {
	for i := len(r.Steps) - 1; i >= 0; i-- {
		if r.Steps[i].ID == id {
			return r.Steps[i].Status == "PASS"
		}
	}
	return false
}

func unavailable(id, method string, r *report) string {
	if !passed(r, "ENV-11") {
		return "管理端会话未就绪，请查看 ENV-11"
	}
	switch id {
	case "USR-02":
		return "需独立验证重复提交的服务端错误码，已保留原账号"
	case "SCN-02":
		return "需要已生效且关闭指定认证方式的隔离场景，未切换生产策略"
	case "CHK-01":
		return "本轮没有不合规安检上报，未修改终端防护设置"
	case "AUTH-02":
		return "需要新建的专用账号和未认证阻断基线"
	case "AUTH-04":
		return "一键执行不向域账号提交错误密码，避免账号锁定。可对专用反向测试账号单独运行 AUTH-04"
	case "AUTH-03":
		return "需要独立 AD 测试身份和未登录终端，可在认证观察中执行"
	case "AUTH-05":
		return "需要 Windows 域会话和 AD 单点登录场景"
	case "AUTH-06", "AUTH-07":
		return "需要测试 UKey 与插拔操作"
	case "AUTH-08", "AUTH-09":
		return "需要测试手机号和短信验证码"
	case "AUTH-10", "AUTH-11":
		return "需要指纹设备及测试人员交互"
	case "AUTH-12", "AUTH-13", "AUTH-14", "AUTH-15", "AUTH-16":
		return "需要对应平台账号、独立会话和人工扫码授权"
	case "TAS-01", "TAS-02", "NAC-02":
		return "需要可读取的服务端日志基线及本次成功的入网会话"
	}
	return "前置检查未满足，请查看本轮日志。用例方式为" + method
}

func runAll(ctx context.Context, c config, r *report) {
	r.Method = "AUTH-01"
	if c.managementToken() == "" {
		r.add("ENV-11", "管理员登录", "BLOCKED", "请填写管理员密码或令牌")
		return
	}
	if !r.has("ENV-11") {
		if _, e := currentSession(ctx, c); e != nil {
			r.add("ENV-11", "管理端会话", "BLOCKED", e.Error())
			return
		}
		r.add("ENV-11", "管理端会话", "PASS", "已验证管理令牌")
	}
	p, _ := loadAuthProfile(c, "AUTH-01")
	c.Username = p.Username
	fmt.Fprintln(console, "[1/6] 配置、环境与驱动")
	readiness(c, r)
	base, e := portalAddress(c.AdminURL)
	u, pe := portalAddress(p.PortalURL)
	host, _ := os.Hostname()
	if e != nil || pe != nil || !strings.EqualFold(base.Hostname(), u.Hostname()) || !strings.EqualFold(host, c.TerminalName) || !localIP(c.SourceIP) || !positiveID.MatchString(c.DeviceID) || c.PollSeconds < 1 || c.TimeoutSeconds < 1 {
		r.add("ENV-00", "执行范围", "BLOCKED", "请核对后台和 Portal 主机、本机名称、源 IP、设备编号及轮询配置")
		return
	}
	installDriver(ctx, c, r)
	localChecks(ctx, c, r)
	var logs remote
	sshHost, _, _ := net.SplitHostPort(c.SSHAddress)
	if strings.EqualFold(sshHost, base.Hostname()) {
		logs, e = openRemote(c)
		if e != nil {
			r.add("ENV-01", "SSH 登录", "BLOCKED", e.Error())
		} else {
			defer logs.client.Close()
			r.add("ENV-01", "SSH 登录", "PASS", "主机密钥已校验")
			preflight(ctx, logs, c, r)
		}
	} else {
		r.add("ENV-01", "SSH 服务器", "BLOCKED", "SSH 与管理端地址不一致")
	}
	if _, e = currentSession(ctx, c); e != nil {
		r.add("ENV-00", "本机设备", "BLOCKED", e.Error())
		return
	}
	fmt.Fprintln(console, "[2/6] 独立测试用户、场景与客户端")
	temp := c
	temp.Username = "asmtest-" + randomID()
	var secret [12]byte
	if _, e = rand.Read(secret[:]); e == nil {
		temp.localSecret = "Aa7!" + hex.EncodeToString(secret[:])
		if e = createViaAdmin(ctx, temp, temp.localSecret, r); e != nil {
			r.add("USR-01", "临时测试用户", "BLOCKED", e.Error())
		}
	}
	createScene(ctx, c, r)
	installAgent(ctx, c, r, logs)
	fmt.Fprintln(console, "[3/6] AD 域认证、安检和两轮准入")
	if p.CreateLocalUser {
		r.add("API-01", "账号保护", "BLOCKED", "全部用例使用已有本地账号，请关闭认证前自动创建选项")
		return
	}
	ad, _ := loadAuthProfile(c, "AUTH-03")
	if reason := adPrerequisite(c, p, ad); reason != "" {
		r.add("AUTH-03", "AD 域认证", "BLOCKED", reason)
	} else if !passed(r, "ENV-09") {
		r.add("AUTH-03", "AD 域认证", "BLOCKED", "Edge 驱动未就绪")
	} else {
		r.Method = "AUTH-03 / AUTH-01"
		if err := endTestSession(ctx, c, p, ad); err != nil {
			r.add("AUTH-03", "AD 会话准备", "BLOCKED", err.Error())
		} else {
			before, err := currentSession(ctx, c)
			if err != nil || before.UserName != "" || before.Allowed {
				r.add("AUTH-03", "AD 会话准备", "BLOCKED", "未确认前一会话结束")
			} else {
				runPhase(ctx, c, logs, ad, before, "ad", "AUTH-03", r)
			}
		}
		if err := endTestSession(ctx, c, ad); err != nil {
			r.add("AD-EXIT", "切回本地账号", "BLOCKED", err.Error())
			return
		}
	}
	fmt.Fprintln(console, "[4/6] 本地 HTTP 接口认证")
	runWindows(ctx, c, "auth-api", r)
	if !passed(r, "API-01") || !passed(r, "AUTH-01") || !passed(r, "ENV-09") {
		if passed(r, "AUTH-01") {
			sceneCheck(ctx, c, r)
		} else {
			r.add("SCN-03", "场景与终端安全域", "BLOCKED", "本地认证未完成，无法核验认证后的场景与安全域")
		}
		deploy(ctx, c, r)
		terminalCheck(ctx, c, "pass", r)
		return
	}
	fmt.Fprintln(console, "[5/6] 阻断基线、浏览器认证、小助手安检与放行")
	baseline, e := currentSession(ctx, c)
	if e != nil || !baseline.matches(p) {
		r.add("NAC-03", "会话基线", "BLOCKED", "当前会话与接口认证不匹配")
		return
	}
	if passed(r, "USR-01") {
		c.negativeUser = temp.Username
		c.localSecret = temp.localSecret
	}
	runPhase(ctx, c, logs, p, baseline, "local", "AUTH-01", r)
}

func adPrerequisite(c config, local, ad authProfile) string {
	if ad.Username == "" || ad.LoginUsername == "" || ad.OptionLabel == "" || os.Getenv(ad.PasswordEnv) == "" {
		return "请填写 AD 账号、登录名、Portal 认证方式和 AD 密码"
	}
	if !c.LogoutBeforeAuth {
		return "请启用一键执行时退出测试账号，以便切换本地和 AD 会话"
	}
	if os.Getenv(local.PasswordEnv) == "" || local.Username == "" {
		return "请先配置本地认证，以便 AD 验证后切回本地"
	}
	a, e := portalAddress(c.AdminURL)
	b, err := portalAddress(ad.PortalURL)
	if e != nil || err != nil || !strings.EqualFold(a.Hostname(), b.Hostname()) {
		return "AD Portal 主机与管理端不一致"
	}
	return ""
}

// Only end a session that still belongs to an explicitly configured test identity.
func endTestSession(ctx context.Context, c config, allowed ...authProfile) error {
	ss, e := currentSession(ctx, c)
	if e != nil {
		return e
	}
	if ss.UserName == "" && !ss.Allowed {
		return nil
	}
	if !c.LogoutBeforeAuth {
		return fmt.Errorf("未启用退出测试会话")
	}
	for _, p := range allowed {
		if !ss.matches(p) {
			continue
		}
		client, err := openPortalAPI(ctx, c, p)
		if err != nil {
			return err
		}
		defer client.client.CloseIdleConnections()
		active, err := currentSession(ctx, c)
		if err != nil || !active.matches(p) || ss.AuthTime != active.AuthTime {
			return fmt.Errorf("会话已改变，取消退出")
		}
		if _, err = client.request(ctx, "net/cutoff", "device_id", c.DeviceID, "remark", "LogOut"); err != nil {
			return err
		}
		// NetController::cutoff locks identical logout requests for two seconds.
		// The following local API login and logout can otherwise finish inside that window.
		unlocked := time.Now().Add(2100 * time.Millisecond)
		wait, stop := context.WithTimeout(ctx, 30*time.Second)
		defer stop()
		for wait.Err() == nil {
			now, err := currentSession(wait, c)
			if err == nil && now.UserName == "" && !now.Allowed {
				policy, err := networkPolicy(wait, c)
				if err == nil && policy == "DENY" {
					select {
					case <-wait.Done():
						return wait.Err()
					case <-time.After(time.Until(unlocked)):
						return nil
					}
				}
			}
			select {
			case <-wait.Done():
			case <-time.After(time.Second):
			}
		}
		return fmt.Errorf("退出后未确认会话结束和 testIp 阻断")
	}
	return fmt.Errorf("当前会话与目标测试账号或来源不符，未退出")
}

func runPhase(ctx context.Context, c config, logs remote, p authProfile, baseline onlineSession, mode, id string, parent *report) {
	r := &report{Mode: "all", Method: id, Started: time.Now()}
	defer func() {
		for _, s := range r.Steps {
			if s.ID != id {
				s.Case = id
			}
			parent.Steps = append(parent.Steps, s)
		}
	}()
	c.Username = p.Username
	var e error
	var tas, broker logCursor
	var dates []string
	seen := map[string]bool{}
	ready := false
	if logs.client != nil {
		fmt.Fprintf(console, "%s 正在读取 %s 下的 TAS、EventBroker 日志位置及七天快照基线\n", id, c.LogDirectory)
		day, de := serverDay(ctx, logs)
		if de != nil && ctx.Err() == nil {
			fmt.Fprintln(console, "读取服务器时间失败，重新建立 SSH 日志连接")
			fresh, err := openRemote(c)
			if err == nil {
				defer fresh.client.Close()
				logs = fresh
				day, de = serverDay(ctx, logs)
			} else {
				de = err
			}
		}
		dates = []string{day}
		var te, be error
		if de == nil {
			tas, te = logs.cursor(ctx, path.Join(c.LogDirectory, c.TASLogName))
			broker, be = logs.cursor(ctx, path.Join(c.LogDirectory, c.BrokerLogName))
		}
		if de == nil && te == nil && be == nil {
			_, e = snapshot(ctx, c, p, dates, seen, true, nil)
			ready = e == nil
		}
		if !ready {
			fmt.Fprintf(console, "%s 日志或快照基线不可用，继续检查入网。日期=%v TAS=%v EventBroker=%v 快照=%v\n", id, de, te, be, e)
		}
	}
	fmt.Fprintf(console, "%s 正在检查当前会话和 testIp，准备浏览器认证\n", id)
	runWindows(ctx, c, mode, r)
	if !r.has("SCN-03") {
		if passed(r, id) {
			sceneCheck(ctx, c, r)
		} else {
			r.add("SCN-03", "场景与终端安全域", "BLOCKED", "本轮未确认新的认证会话，无法核验认证后的场景与安全域")
		}
	}
	if !r.has("CLI-01") {
		deploy(ctx, c, r)
	}
	if !r.has("CHK-02") {
		terminalCheck(ctx, c, "pass", r)
	}
	if !passed(r, "NAC-04") {
		return
	}
	if mode == "local" {
		fmt.Fprintln(console, "[6/6] 本地认证快照、事件消费与两轮自然准入计算")
	} else {
		fmt.Fprintln(console, "AD 认证快照、事件消费与两轮自然准入计算")
	}
	if !ready {
		r.add("NAC-01", "即时放行", "PASS", "已核对 networkTest 和源 IP，未取得日志基线")
		return
	}
	watch, stop := context.WithTimeout(ctx, time.Duration(c.TimeoutSeconds)*time.Second)
	defer stop()
	monitorAdmission(watch, apiMonitor{logs}, c, r, p, baseline, tas, broker, dates, seen, time.Duration(c.PollSeconds)*time.Second)
}
