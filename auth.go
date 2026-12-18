package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

type authProfile struct {
	reenter         bool
	browserArgs     []string
	Username        string   `json:"username"`
	LoginUsername   string   `json:"loginUsername"`
	SessionUsername string   `json:"sessionUsername"`
	OptionLabel     string   `json:"optionLabel"`
	PasswordEnv     string   `json:"passwordEnv"`
	PortalURL       string   `json:"portalUrl"`
	Sources         []string `json:"sources"`
	CreateLocalUser bool     `json:"createLocalUser"`
}

type authBrief struct{ UserName, Source string }

func (b authBrief) matches(username string, sources []string) bool {
	if !strings.EqualFold(b.UserName, username) {
		return false
	}
	for _, source := range sources {
		if source != "" && strings.EqualFold(source, b.Source) {
			return true
		}
	}
	return len(sources) == 0
}

func loadAuthProfile(c config, caseID string) (authProfile, bool) {
	profile := c.AuthProfiles[caseID]
	var choices []string
	switch caseID {
	case "AUTH-01", "AUTH-02":
		choices = []string{"AuthUser", "AuthLocalhost"}
	case "AUTH-03", "AUTH-04":
		choices = []string{"AuthAdDomain"}
	case "AUTH-16":
		choices = []string{"AuthFeiShu"}
	}
	if len(profile.Sources) == 0 {
		profile.Sources = choices
	}
	if profile.Username == "" && caseID != "AUTH-03" && caseID != "AUTH-04" && caseID != "AUTH-16" {
		profile.Username = c.Username
	}
	if profile.LoginUsername == "" {
		profile.LoginUsername = profile.Username
	}
	if profile.SessionUsername == "" {
		profile.SessionUsername = profile.Username
	}
	if profile.PortalURL == "" {
		profile.PortalURL = c.PortalURL
	}
	return profile, len(choices) > 0
}

func portalAddress(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return nil, errors.New("请配置测试终端可访问的 HTTP(S) Portal 地址")
	}
	return u, nil
}

func secretEnvs(c config, profile authProfile) []string {
	return []string{c.adminPasswordName(), c.AdminTokenEnv, c.SSHPasswordEnv, c.ClientTokenEnv, c.LocalUserPasswordEnv, profile.PasswordEnv}
}

// showPortal 只打开 Portal 并尽量选中认证方式，不提交任何凭据，供人工完成设备或外部身份交互。
func (b *edge) showPortal(ctx context.Context, portal *url.URL, label string) error {
	if err := b.call(ctx, http.MethodPost, b.session+"/url", map[string]string{"url": portal.String()}, nil); err != nil {
		return err
	}
	if strings.TrimSpace(label) == "" {
		return nil
	}
	return waitFor(ctx, func() error {
		if err := b.checkOrigin(ctx, portal); err != nil {
			return err
		}
		var found bool
		if err := b.call(ctx, http.MethodPost, b.session+"/execute/sync", map[string]any{
			"script": selectAuthOption, "args": []string{label},
		}, &found); err != nil {
			return err
		}
		if !found {
			return errors.New("未找到配置的认证方式")
		}
		return nil
	})
}

func openPortalForOperator(ctx context.Context, c config, profile authProfile) func() {
	portal, err := portalAddress(profile.PortalURL)
	if err != nil {
		fmt.Fprintln(console, "未配置可用的 Portal 地址，请手动打开 Portal 完成认证。")
		return func() {}
	}
	browser, err := startEdge(ctx, c.EdgeDriverPath, secretEnvs(c, profile), profile.browserArgs...)
	if err != nil {
		fmt.Fprintf(console, "未能自动打开 Portal（%v），请手动访问 %s 完成认证。\n", err, portal)
		return func() {}
	}
	opened, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	if err := browser.showPortal(opened, portal, profile.OptionLabel); err != nil {
		fmt.Fprintf(console, "已打开 Portal，但未自动选中认证方式（%v）。\n", err)
	}
	return browser.close
}

func authenticatePortal(ctx context.Context, c config, profile authProfile, caseID string, result *report) (*edge, error) {
	portal, err := portalAddress(profile.PortalURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(profile.OptionLabel) == "" {
		return nil, errors.New("请填写 Portal 上显示的认证方式名称 optionLabel")
	}
	_, negative := negativeCases[caseID]
	password := os.Getenv(profile.PasswordEnv)
	if caseID == "AUTH-01" && c.localSecret != "" {
		password = c.localSecret
	}
	if caseID != "AUTH-16" && password == "" {
		return nil, errors.New("密码环境变量未配置")
	}
	if negative {
		password, err = mismatchPassword(password)
		if err != nil {
			return nil, err
		}
	}
	if profile.CreateLocalUser && !negative {
		if caseID != "AUTH-01" {
			return nil, errors.New("仅本地用户名密码用例支持创建本地测试账号")
		}
		c.Username = profile.Username
		c.LocalUserPasswordEnv = profile.PasswordEnv
		createUser(ctx, c, result)
		if result.Steps[len(result.Steps)-1].Status != "PASS" {
			return nil, errors.New("创建本地测试账号失败或待确认")
		}
	}
	browser, err := startEdge(ctx, c.EdgeDriverPath, secretEnvs(c, profile), profile.browserArgs...)
	if err != nil {
		return nil, err
	}
	if err := browser.startAuth(ctx, portal, profile, caseID, password); err != nil {
		browser.close()
		return nil, err
	}
	if caseID == "AUTH-16" {
		fmt.Fprintln(console, "飞书二维码已打开，请用测试账号扫码并确认授权。后续检查自动运行。")
	} else if negative {
		fmt.Fprintln(console, "已提交无效凭据，正在确认认证失败且访问仍受限。")
	} else {
		fmt.Fprintln(console, "已提交 Portal 认证，等待 ASM 写入认证结果。若场景另有安检要求，请完成安检。")
	}
	return browser, nil
}

type onlineSession struct {
	Scope                        admissionScope
	UserName, AuthType, AuthTime string
	Allowed                      bool
}

func currentSession(ctx context.Context, c config) (onlineSession, error) {
	data, err := adminPOST(ctx, c, "/backend/api/device/currentStatus", map[string]string{"DeviceId": c.DeviceID})
	if err != nil {
		return onlineSession{}, err
	}
	return decodeSession(data, c)
}

func decodeSession(data []byte, c config) (onlineSession, error) {
	var current struct {
		DeviceID json.RawMessage
		SceneID  json.RawMessage
		Domain   *[]struct{ ID json.RawMessage }
		AuthInfo struct {
			UserName, AuthType string
			AuthTime           json.RawMessage
		}
		IPAccessInfo []struct {
			IP     string
			Access *bool
		}
	}
	if err := json.Unmarshal(data, &current); err != nil || strings.Trim(string(current.DeviceID), `"`) != c.DeviceID {
		return onlineSession{}, errors.New("当前准入状态未返回指定 DeviceID")
	}
	timeValue := strings.Trim(string(current.AuthInfo.AuthTime), `"`)
	if timeValue == "null" || timeValue == "0" {
		timeValue = ""
	}
	currentAuth := onlineSession{UserName: current.AuthInfo.UserName, AuthType: current.AuthInfo.AuthType, AuthTime: timeValue}
	if current.Domain != nil {
		ids := []string{}
		for _, domain := range *current.Domain {
			ids = append(ids, rawText(domain.ID))
		}
		currentAuth.Scope, _ = parseScope(rawText(current.SceneID), ids)
	}
	found := false
	for _, address := range current.IPAccessInfo {
		if address.IP != c.SourceIP {
			continue
		}
		if address.Access == nil || (found && currentAuth.Allowed != *address.Access) {
			return onlineSession{}, errors.New("源 IP 放行状态缺失或冲突")
		}
		found = true
		currentAuth.Allowed = *address.Access
	}
	if !found {
		return onlineSession{}, errors.New("当前准入状态缺少指定源 IP")
	}
	return currentAuth, nil
}

func (s onlineSession) matches(profile authProfile) bool {
	return s.AuthTime != "" && (authBrief{s.UserName, "Auth" + s.AuthType}).matches(profile.SessionUsername, profile.Sources)
}

type admissionScope struct{ Scene, Domains string }

func (s admissionScope) String() string {
	if s.Scene == "" {
		return "场景或可访问域信息不完整"
	}
	return "场景 ID=" + s.Scene + "，可访问域 ID=" + s.Domains
}
func parseScope(scene string, ids []string) (admissionScope, error) {
	clean := func(v string) (string, error) {
		n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
		if err != nil {
			return "", errors.New("场景和可访问域 ID 必须是非负整数")
		}
		return strconv.FormatUint(n, 10), nil
	}
	scene, err := clean(scene)
	if err != nil {
		return admissionScope{}, err
	}
	set := map[string]bool{}
	var sorted []string
	for _, v := range ids {
		id, err := clean(v)
		if err != nil {
			return admissionScope{}, err
		}
		if !set[id] {
			sorted = append(sorted, id)
			set[id] = true
		}
	}
	sort.Strings(sorted)
	return admissionScope{scene, "[" + strings.Join(sorted, ",") + "]"}, nil
}

func expectedScope(c config) (admissionScope, error) {
	scene := strings.TrimSpace(c.ExpectedSceneID)
	domains := strings.TrimSpace(c.ExpectedDomainIDs)
	var ids []string
	if domains != "" && domains != "[]" {
		ids = strings.Split(strings.ReplaceAll(domains, "，", ","), ",")
	}
	if scene == "" {
		scene = "0"
	}
	s, err := parseScope(scene, ids)
	if strings.TrimSpace(c.ExpectedSceneID) == "" {
		s.Scene = ""
	}
	if domains == "" {
		s.Domains = ""
	}
	return s, err
}
func (s admissionScope) matches(want admissionScope) bool {
	return s.Scene != "" && s.Domains != "" && (want.Scene == "" || want.Scene == s.Scene) && (want.Domains == "" || want.Domains == s.Domains)
}
