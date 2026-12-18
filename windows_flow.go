package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

func networkPolicy(ctx context.Context, c config) (string, error) {
	if net.ParseIP(c.SourceIP).To4() == nil || net.ParseIP(c.TargetIP).To4() == nil {
		return "", errors.New("请配置源和目标 IPv4")
	}
	raw, e := adminPOST(ctx, c, "/backend/api/networkTest", map[string]any{"source_ip": c.SourceIP, "destination_ip": c.TargetIP, "IsNat": false, "IsPrintDetails": false, "TTL": "", "DSCP": ""})
	if e != nil {
		return "", e
	}
	var v struct {
		Code json.RawMessage
		Info string
	}
	if json.Unmarshal(raw, &v) != nil || rawText(v.Code) != "200" {
		return "", errors.New("networkTest 返回格式或业务码异常")
	}
	return classifyPolicy(v.Info)
}

func sceneCheck(ctx context.Context, c config, r *report) {
	const label = "场景与终端安全域"
	want, e := expectedScope(c)
	if e != nil || !positiveID.MatchString(want.Scene) || want.Domains == "" {
		r.add("SCN-03", label, "BLOCKED", "请配置 expectedSceneId 和 expectedDomainIds")
		return
	}
	raw, e := adminPOST(ctx, c, "/backend/api/scence/"+want.Scene, nil)
	if e != nil {
		r.add("SCN-03", label, "BLOCKED", e.Error())
		return
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		r.add("SCN-03", label, "BLOCKED", "场景详情不可读")
		return
	}
	ss, e := currentSession(ctx, c)
	if e != nil {
		r.add("SCN-03", label, "BLOCKED", e.Error())
		return
	}
	ok := ss.Scope.matches(want) && rawText(fields["SceneID"]) == want.Scene && rawText(fields["IsEnable"]) == "1"
	evidence := ss.Scope.String()
	for _, k := range strings.Fields("auth agent installClientFirst policy beforeRegion afterRegion") {
		got := rawText(fields[k])
		evidence += fmt.Sprintf("，%s=%s", k, got)
		expected, exists := c.ExpectedScene[k]
		if !exists {
			r.add("SCN-03", label, "BLOCKED", evidence+"，缺少 expectedScene."+k)
			return
		}
		if fields[k] == nil || got != expected {
			ok = false
			evidence += "（预期 " + expected + "）"
		}
	}
	if !ok {
		r.add("SCN-03", label, "FAIL", evidence+"，期望 "+want.String())
		return
	}
	r.add("SCN-03", label, "PASS", evidence)
}

// Only end the configured local account's session on the selected terminal.
func signOut(ctx context.Context, c config, p authProfile) error {
	u, e := portalAddress(p.PortalURL)
	if e != nil {
		return e
	}
	b, e := startEdge(ctx, c.EdgeDriverPath, secretEnvs(c, p), p.browserArgs...)
	if e != nil {
		return e
	}
	defer b.close()
	if e = b.call(ctx, "POST", b.session+"/url", map[string]string{"url": u.String()}, nil); e != nil {
		return e
	}
	short, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()
	js := func(script string) (bool, error) {
		if e := b.checkOrigin(short, u); e != nil {
			return false, e
		}
		var ok bool
		e := b.call(short, "POST", b.session+"/execute/sync", map[string]any{"script": script, "args": []string{p.SessionUsername, c.SourceIP}}, &ok)
		return ok, e
	}
	e = waitFor(short, func() error {
		ok, e := js(`const item=[...document.querySelectorAll('.accountOperation .text')].find(x=>x.textContent.trim()==='退出登录');
 if(!item||!document.body.innerText.includes(arguments[1])||item.closest('li')?.querySelector('.tools-text')?.textContent.trim()!==arguments[0])return false;
 item.click();return true`)
		if e != nil {
			return e
		}
		if !ok {
			return errors.New("未找到匹配当前账号和源 IP 的退出入口")
		}
		return nil
	})
	if e != nil {
		return e
	}
	time.Sleep(time.Second)
	_, _ = js(`const x=[...document.querySelectorAll('button,a,span,div')].reverse().find(x=>x.getClientRects().length&&/^(确认|确定)$/.test(x.innerText?.trim())&&/退出登录|确认退出|确定退出|下线/.test(x.parentElement?.parentElement?.parentElement?.innerText||''));if(x)x.click();return !!x`)
	time.Sleep(2 * time.Second)
	return nil
}

func runWindows(ctx context.Context, c config, mode string, r *report) {
	if c.TimeoutSeconds < 1 || c.PollSeconds < 1 {
		r.add("ENV-00", "时间配置", "BLOCKED", "超时和轮询间隔必须为正数")
		return
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(c.TimeoutSeconds)*time.Second)
	defer cancel()
	host, _ := os.Hostname()
	if !strings.EqualFold(host, c.TerminalName) || !localIP(c.SourceIP) || !positiveID.MatchString(c.DeviceID) {
		r.add("ENV-00", "终端", "BLOCKED", "核对本机名称、源 IP 和设备 ID")
		return
	}
	old, e := currentSession(ctx, c)
	if e != nil {
		r.add("ENV-07", "终端状态", "BLOCKED", e.Error())
		return
	}
	switch mode {
	case "scene":
		sceneCheck(ctx, c, r)
		return
	case "apply-scene":
		createScene(ctx, c, r)
		return
	case "install":
		installAgent(ctx, c, r)
		return
	}
	method, label := "AUTH-01", "本地密码认证"
	if mode == "ad" {
		method, label = "AUTH-03", "AD 域密码认证"
	}
	p, _ := loadAuthProfile(c, method)
	p.browserArgs = []string{"--no-proxy-server", "--headless=new"}
	p.reenter = true
	u, err := portalAddress(p.PortalURL)
	base, be := portalAddress(c.AdminURL)
	if err != nil || be != nil || !strings.EqualFold(base.Hostname(), u.Hostname()) || p.Username == "" || os.Getenv(p.PasswordEnv) == "" || (mode != "auth-api" && p.OptionLabel == "") {
		r.add(method, label, "BLOCKED", "检查同主机 Portal 地址、账号、密码环境变量与认证方式")
		return
	}
	addr := c.SourceIP + " → " + c.TargetIP
	policy := ""
	if mode != "auth-api" {
		policy, e = networkPolicy(ctx, c)
		if e != nil {
			r.add("NAC-03", "testIp", "BLOCKED", e.Error())
			return
		}
		r.add("ENV-07", "初始状态", "PASS", fmt.Sprintf("%s，testIp=%s，认证时间=%s", addr, policy, old.AuthTime))
	}
	if old.UserName != "" && !strings.EqualFold(old.UserName, p.SessionUsername) {
		r.add(method, "会话保护", "BLOCKED", "当前终端登录的是其他账号")
		return
	}
	if mode != "auth-api" && c.LogoutBeforeAuth && old.UserName != "" {
		if p.CreateLocalUser || !old.matches(p) {
			r.add(method, "会话保护", "BLOCKED", "仅允许退出指定身份和认证来源的会话")
			return
		}
		if mode == "local-api" || mode == "ad" || r.Mode == "all" {
			var client *portalAPI
			client, e = openPortalAPI(ctx, c, p)
			if e == nil {
				_, e = client.request(ctx, "net/cutoff", "device_id", c.DeviceID, "remark", "LogOut")
				client.client.CloseIdleConnections()
			}
		} else {
			e = signOut(ctx, c, p)
		}
		if e != nil {
			r.add("NAC-03", "退出登录", "BLOCKED", e.Error())
			return
		}
		limit := time.Now().Add(25 * time.Second)
		for {
			policy, e = networkPolicy(ctx, c)
			if e == nil && policy == "DENY" || time.Now().After(limit) || ctx.Err() != nil {
				break
			}
			time.Sleep(time.Second)
		}
	}
	denied := policy == "DENY" && e == nil
	if mode != "auth-api" {
		if denied {
			r.add("ENV-10", "认证前 testIp", "PASS", addr+" DENY")
		} else {
			r.add("ENV-10", "认证前 testIp", "BLOCKED", addr+" 未观测到阻断，当前 "+policy)
		}
	}
	if mode == "ad" && !denied {
		r.add(method, label, "BLOCKED", "未确认 AD 认证前阻断，停止提交")
		return
	}
	if mode == "local" && denied && c.negativeUser != "" {
		checkRejection(ctx, c, p, r)
	}
	if mode == "local-api" || mode == "auth-api" {
		if p.CreateLocalUser {
			c.Username = p.Username
			c.LocalUserPasswordEnv = p.PasswordEnv
			createUser(ctx, c, r)
			if r.Steps[len(r.Steps)-1].Status != "PASS" {
				return
			}
		}
		client, err := openPortalAPI(ctx, c, p)
		if err == nil {
			defer client.client.CloseIdleConnections()
			err = client.login(ctx, c, p, os.Getenv(p.PasswordEnv))
		}
		if err != nil {
			r.add(method, "Portal 接口认证", "BLOCKED", err.Error())
			return
		}
		r.add("API-01", "Portal 接口提交", "PASS", "设备 ID="+c.DeviceID+"，auth/index 返回成功，等待新会话")
	} else {
		c.localSecret = ""
		b, err := authenticatePortal(ctx, c, p, method, r)
		if err != nil {
			r.add(method, label, "BLOCKED", err.Error())
			return
		}
		defer b.close()
	}
	authWait := time.Now().Add(60 * time.Second)
	authenticated := false
	var authTime string
	defer func() {
		if mode != "auth-api" && ctx.Err() == nil {
			sceneCheck(ctx, c, r)
			deploy(ctx, c, r)
			terminalCheck(ctx, c, "pass", r)
		}
	}()
	for {
		ss, err := currentSession(ctx, c)
		if authenticated && err == nil && (ss.AuthTime != authTime || !ss.matches(p)) {
			r.add("NAC-03", "准入变化", "BLOCKED", "认证会话已经改变，本轮停止采样")
			return
		}
		fresh := err == nil && ss.matches(p) && ss.AuthTime != "" && (old.AuthTime == "" || ss.AuthTime > old.AuthTime)
		if !authenticated && time.Now().After(authWait) {
			r.add(method, label, "BLOCKED", "60 秒内未确认匹配的新会话，请核对认证方式、账号和凭据")
			return
		}
		if fresh && !authenticated {
			authenticated = true
			authTime = ss.AuthTime
			r.add(method, label, "PASS", p.Username+"，"+old.AuthTime+" → "+ss.AuthTime)
		}
		if fresh && mode == "auth-api" {
			return
		}
		if fresh && ss.Allowed {
			policy, e = networkPolicy(ctx, c)
			if e == nil && policy == "ALLOW" {
				state, err := deviceState(ctx, c)
				if err == nil && state.CheckDot == "success" && state.CheckTime != "" && state.CheckTime >= ss.AuthTime {
					r.add("NAC-04", "认证后 testIp", "PASS", addr+" ALLOW，源 IP 已放行")
					if denied {
						r.add("NAC-03", "准入变化", "PASS", addr+" DENY → ALLOW")
					} else {
						r.add("NAC-03", "准入变化", "BLOCKED", "仅有放行证据")
					}
					return
				}
			}
		}
		select {
		case <-ctx.Done():
			if !authenticated {
				r.add(method, label, "BLOCKED", "未确认新会话，检查 Portal 和账号状态")
			}
			if mode == "auth-api" {
				return
			}
			r.add("NAC-03", "准入变化", "BLOCKED", "未同时确认新会话、本次安检通过和放行。最后 testIp="+policy)
			return
		case <-time.After(time.Duration(c.PollSeconds) * time.Second):
		}
	}
}

func checkRejection(ctx context.Context, c config, p authProfile, r *report) {
	if !testAccount.MatchString(c.negativeUser) {
		return
	}
	p.LoginUsername = c.negativeUser
	u, e := portalAddress(p.PortalURL)
	if e != nil {
		return
	}
	before, e := currentSession(ctx, c)
	if e != nil || before.Allowed || before.UserName != "" {
		return
	}
	b, e := startEdge(ctx, c.EdgeDriverPath, secretEnvs(c, p), p.browserArgs...)
	if e != nil {
		r.add("AUTH-02", "无效密码", "BLOCKED", e.Error())
		return
	}
	defer b.close()
	wrong, e := mismatchPassword(c.localSecret)
	if e != nil {
		return
	}
	if e = b.startAuth(ctx, u, p, "AUTH-02", wrong); e != nil {
		r.add("AUTH-02", "无效密码", "BLOCKED", e.Error())
		return
	}
	feedback := rejectionMessage(b.feedback(ctx))
	active, e := currentSession(ctx, c)
	policy, err := networkPolicy(ctx, c)
	switch {
	case e != nil || err != nil:
		r.add("AUTH-02", "无效密码", "BLOCKED", "未取得认证后状态")
	case active.Allowed || active.AuthTime != before.AuthTime || policy != "DENY":
		r.add("AUTH-02", "无效密码", "FAIL", "错误密码提交后会话或放行状态异常")
	case feedback == "":
		r.add("AUTH-02", "无效密码", "BLOCKED", "未观察到明确的拒绝提示，仍为 DENY")
	default:
		r.add("AUTH-02", "无效密码", "PASS", c.negativeUser+"，"+feedback+"，无新会话，testIp=DENY")
	}
}
