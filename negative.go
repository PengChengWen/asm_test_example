package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

var negativeCases = map[string]string{
	"AUTH-02": "本地用户名密码-错误密码",
	"AUTH-04": "AD 域账号密码-无效域凭据",
}

// mismatchPassword 由已配置密码派生一个必定不同的值，避免为负向用例另存一份错误凭据。
func mismatchPassword(password string) (string, error) {
	if password == "" {
		return "", errors.New("密码环境变量未配置")
	}
	if last := password[len(password)-1]; len(password) < 60 {
		return password + "-asmtest-x", nil
	} else if last == 'x' {
		return password[:len(password)-1] + "y", nil
	} else {
		return password[:len(password)-1] + "x", nil
	}
}

// feedback 读取 Portal 当前页面文字，用于记录认证失败时的提示。
func (b *edge) feedback(ctx context.Context) string {
	select {
	case <-ctx.Done():
		return ""
	case <-time.After(1500 * time.Millisecond):
	}
	var text string
	if err := b.call(ctx, "POST", b.session+"/execute/sync", map[string]any{
		"script": `return ((document.body && document.body.innerText) || '').replace(/\s+/g, ' ').trim().slice(0, 240);`,
		"args":   []string{},
	}, &text); err != nil {
		return ""
	}
	return strings.TrimSpace(text)
}

var rejectionHint = []string{"密码错误", "用户名或密码", "账号或密码", "认证失败", "登录失败", "验证失败", "不正确", "无效", "不存在"}

func rejectionMessage(text string) string {
	for _, hint := range rejectionHint {
		if strings.Contains(text, hint) {
			return hint
		}
	}
	return ""
}

func runNegative(ctx context.Context, r remote, c config, baseline onlineSession, feedback string, result *report) {
	id := result.Method
	label := negativeCases[id]
	deadline := time.Now().Add(30 * time.Second)
	ticker := time.NewTicker(time.Duration(c.PollSeconds) * time.Second)
	defer ticker.Stop()
	for {
		active, err := currentSession(ctx, c)
		if err != nil {
			result.add(id, label, "BLOCKED", "无法读取终端准入状态。"+err.Error())
			return
		}
		if active.AuthTime != baseline.AuthTime {
			result.add(id, label, "FAIL", "错误凭据提交后出现了新的认证会话，AuthTime="+active.AuthTime)
			return
		}
		policy, err := r.policy(ctx, c)
		if err != nil {
			result.add(id, label, "BLOCKED", "testIp 无法判定。"+err.Error())
			return
		}
		if policy != "DENY" || terminalProbe(ctx, c) {
			result.add(id, label, "FAIL", "错误凭据提交后受控目标不再受限，testIp 判定="+policy)
			return
		}
		if time.Now().After(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			result.add(id, label, "BLOCKED", "等待认证失败确认时被中断")
			return
		case <-ticker.C:
		}
	}
	session := "未认证"
	if baseline.AuthTime != "" {
		session = "AuthTime=" + baseline.AuthTime
	}
	evidence := fmt.Sprintf("提交错误凭据后服务端认证会话保持%s，testIp 仍阻断且指定源不可达", session)
	if hint := rejectionMessage(feedback); hint != "" {
		evidence += "；Portal 提示包含「" + hint + "」：" + feedback
	} else if feedback != "" {
		evidence += "；Portal 页面：" + feedback
	} else {
		evidence += "；未读取到 Portal 页面文字，以服务端状态为准"
	}
	result.add(id, label, "PASS", evidence)
}
