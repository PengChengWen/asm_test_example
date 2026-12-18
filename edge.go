package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

type edge struct {
	base, session string
	client        *http.Client
	stop          context.CancelFunc
	stopped       <-chan struct{}
}

func startEdge(ctx context.Context, executable string, secretEnv []string, browserArgs ...string) (*edge, error) {
	if executable == "" {
		executable = defaultDriverPath()
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	listener.Close()
	process, stop := context.WithCancel(ctx)
	cmd := exec.CommandContext(process, executable, "--port="+port)
	cmd.Env = make([]string, 0)
	for _, item := range os.Environ() {
		key, _, _ := strings.Cut(item, "=")
		hide := false
		for _, secret := range secretEnv {
			hide = hide || strings.EqualFold(key, secret)
		}
		if !hide {
			cmd.Env = append(cmd.Env, item)
		}
	}
	if err := cmd.Start(); err != nil {
		stop()
		return nil, errors.New("无法启动 msedgedriver.exe，请配置与 Edge 版本匹配的驱动路径")
	}
	stopped := make(chan struct{})
	go func() { _ = cmd.Wait(); close(stopped) }()
	browser := &edge{base: "http://127.0.0.1:" + port, client: &http.Client{
		Timeout: 22 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, stop: stop, stopped: stopped}
	ready, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	err = waitFor(ready, func() error {
		select {
		case <-stopped:
			return errors.New("Edge WebDriver 已停止")
		default:
		}
		var state struct{ Ready bool }
		if err := browser.call(ready, http.MethodGet, "/status", nil, &state); err != nil {
			return err
		}
		if !state.Ready {
			return errors.New("Edge WebDriver 尚未就绪")
		}
		return nil
	})
	if err != nil {
		browser.close()
		return nil, errors.New("无法连接本机 Edge WebDriver")
	}
	var session struct {
		SessionID string `json:"sessionId"`
	}
	err = browser.call(ctx, http.MethodPost, "/session", map[string]any{
		"capabilities": map[string]any{"alwaysMatch": map[string]any{
			"browserName": "MicrosoftEdge", "pageLoadStrategy": "eager",
			"ms:edgeOptions": map[string]any{"args": append([]string{}, browserArgs...), "prefs": map[string]any{"credentials_enable_service": false, "profile.password_manager_enabled": false}},
		}},
	}, &session)
	if err != nil || session.SessionID == "" {
		browser.close()
		return nil, errors.New("Edge WebDriver 无法创建交互会话，请检查浏览器和驱动版本")
	}
	browser.session = "/session/" + url.PathEscape(session.SessionID)
	return browser, nil
}

func (b *edge) close() {
	if b.session != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		_ = b.call(ctx, http.MethodDelete, b.session, nil, nil)
		cancel()
	}
	b.stop()
	<-b.stopped
}

func (b *edge) call(ctx context.Context, method, endpoint string, payload, response any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	var reader io.Reader
	if payload != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, b.base+endpoint, reader)
	if err != nil {
		return err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := b.client.Do(req)
	if err != nil {
		return errors.New("本机 WebDriver 请求失败")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("本机 WebDriver 返回 HTTP %d", res.StatusCode)
	}
	if response == nil {
		return nil
	}
	var result struct{ Value json.RawMessage }
	if err := json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(&result); err != nil {
		return err
	}
	return json.Unmarshal(result.Value, response)
}

func waitFor(ctx context.Context, ready func() error) error {
	for {
		if err := ready(); err == nil {
			return nil
		} else {
			select {
			case <-ctx.Done():
				return err
			case <-time.After(350 * time.Millisecond):
			}
		}
	}
}

func (b *edge) checkOrigin(ctx context.Context, portal *url.URL) error {
	var current string
	if err := b.call(ctx, http.MethodGet, b.session+"/url", nil, &current); err != nil {
		return err
	}
	u, err := url.Parse(current)
	if err != nil || !strings.EqualFold(u.Host, portal.Host) || u.Scheme != portal.Scheme {
		return errors.New("浏览器当前地址与已配置的 Portal 来源不一致")
	}
	return nil
}

// The San portal shows the active label separately and omits it from the option list.
const selectAuthOption = `
const label = arguments[0];
if (arguments[1] === "reenter" && !window.asmReentry && document.body.innerText.includes('您的终端已入网')) {
  const link = Array.from(document.querySelectorAll('body *')).reverse()
    .find(el => el.innerText?.trim() === '重新入网' && el.getClientRects().length);
  if (link) { window.asmReentry = true; link.click(); return false; }
}
const tag = document.querySelector('.auth-type-tag');
if (tag) {
  const title = tag.cloneNode(true);
  title.querySelectorAll('.iconfont').forEach(icon => icon.remove());
  if (title.textContent.trim() === label) return true;
}
const option = Array.from(document.querySelectorAll('.more-auth-type-com .type-item [title]'))
  .find(item => item.getAttribute('title') === label);
if (option) {
  option.closest('.type-item').click();
  return false;
}
const enter = document.querySelector('#ui-access-message-button-access');
if (enter && enter.getClientRects().length) {
  enter.click();
}
return false;`

func (b *edge) startAuth(ctx context.Context, portal *url.URL, profile authProfile, caseID, password string) error {
	initial, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	if err := b.call(initial, http.MethodPost, b.session+"/url", map[string]string{"url": portal.String()}, nil); err != nil {
		return err
	}
	if err := waitFor(initial, func() error {
		if err := b.checkOrigin(initial, portal); err != nil {
			return err
		}
		var found bool
		if err := b.call(initial, http.MethodPost, b.session+"/execute/sync", map[string]any{
			"script": selectAuthOption, "args": authArgs(profile),
		}, &found); err != nil {
			return err
		}
		if !found {
			return errors.New("未找到配置的认证方式，请核对认证源别名与场景配置")
		}
		return nil
	}); err != nil {
		return err
	}
	if caseID == "AUTH-16" {
		_, err := b.element(initial, `#feishu_qrcode_login iframe, #feishu_qrcode_login img, #feishu_qrcode_login canvas`)
		if err != nil {
			return errors.New("飞书二维码未加载，检查应用回调配置和终端到飞书的连接")
		}
		return nil
	}
	var requireManual bool
	if err := b.call(initial, http.MethodPost, b.session+"/execute/sync", map[string]any{
		"script": `const el = document.querySelector('#ui-access-auth-input-verify'); return !!(el && el.getClientRects().length);`, "args": []string{},
	}, &requireManual); err != nil {
		return err
	}
	if requireManual {
		return errors.New("Portal 要求验证码，请改用 observe 模式并在终端完成验证")
	}
	for _, input := range []struct{ selector, value string }{
		{"#ui-access-auth-input-username", profile.LoginUsername}, {"#ui-access-auth-input-password", password},
	} {
		element, err := b.element(initial, input.selector)
		if err != nil {
			return errors.New("未找到 Portal 认证输入框")
		}
		if err := b.checkOrigin(initial, portal); err != nil {
			return err
		}
		if err := b.call(initial, http.MethodPost, element+"/clear", map[string]any{}, nil); err != nil {
			return err
		}
		if err := b.call(initial, http.MethodPost, element+"/value", map[string]string{"text": input.value}, nil); err != nil {
			return err
		}
	}
	submit, err := b.element(initial, "#ui-access-auth-submit")
	if err != nil {
		return errors.New("未找到 Portal 认证提交按钮")
	}
	if err := b.checkOrigin(initial, portal); err != nil {
		return err
	}
	return b.call(initial, http.MethodPost, submit+"/click", map[string]any{}, nil)
}

func (b *edge) element(ctx context.Context, selector string) (string, error) {
	var result struct {
		ID string `json:"element-6066-11e4-a52e-4f735466cecf"`
	}
	err := waitFor(ctx, func() error {
		if err := b.call(ctx, http.MethodPost, b.session+"/element", map[string]string{"using": "css selector", "value": selector}, &result); err != nil {
			return err
		}
		if result.ID == "" {
			return errors.New("未找到 Portal 元素")
		}
		return nil
	})
	return b.session + "/element/" + url.PathEscape(result.ID), err
}

// Only use the Portal's own visible retry link, once per authenticated session.
func (b *edge) retryAgentWake(parent context.Context, portal *url.URL) string {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	if err := b.checkOrigin(ctx, portal); err != nil {
		return "Portal 地址已改变或页面已关闭，未重试唤醒"
	}
	var result string
	err := b.call(ctx, http.MethodPost, b.session+"/execute/sync", map[string]any{
		"script": `
const text = document.body?.innerText || '';
if (text.includes('请手动重启小助手')) return 'Portal 提示需要重启小助手';
if (text.includes('请重启电脑')) return 'Portal 提示需要重启电脑';
const link = document.querySelector('a#ui-access-evoke-wake-up');
if (!link || !link.getClientRects().length || getComputedStyle(link).visibility !== 'visible') {
  return text.includes('唤醒小助手失败') ? 'Portal 提示唤醒小助手失败' : 'Portal 未显示小助手唤醒重试入口';
}
link.click();
return '已通过 Portal 重试唤醒小助手，等待 ASM 安检结果';`,
		"args": []string{},
	}, &result)
	if err != nil {
		return "无法读取 Portal 唤醒状态"
	}
	return result
}

func authArgs(p authProfile) []string {
	if p.reenter {
		return []string{p.OptionLabel, "reenter"}
	}
	return []string{p.OptionLabel}
}
