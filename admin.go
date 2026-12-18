package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

func (c config) managementToken() string {
	if c.sessionToken != "" {
		return c.sessionToken
	}
	return os.Getenv(c.AdminTokenEnv)
}
func (c config) adminPasswordName() string {
	if c.AdminPasswordEnv == "" {
		return "ASM_ADMIN_PASSWORD"
	}
	return c.AdminPasswordEnv
}

func loginASM(ctx context.Context, c config, password string) (string, error) {
	base, err := portalAddress(c.AdminURL)
	if err != nil || base.Scheme != "https" {
		return "", errors.New("自动登录要求 HTTPS 管理地址")
	}
	client, err := adminClient(c)
	if err != nil {
		return "", err
	}
	defer client.CloseIdleConnections()
	request := func(route string, body []byte, v any) error {
		method := "GET"
		if body != nil {
			method = "POST"
		}
		req, err := http.NewRequestWithContext(ctx, method, base.ResolveReference(&url.URL{Path: route}).String(), bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("User-Agent", browserUserAgent)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", "application/json")
		res, err := client.Do(req)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return fmt.Errorf("后台登录接口 HTTP %d", res.StatusCode)
		}
		if json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(v) != nil {
			return errors.New("后台登录响应无法解析")
		}
		return nil
	}
	var info struct {
		AdministratorInfo struct {
			RsaPublicKey string
			LoginCode    json.RawMessage
		}
	}
	if err = request("/backend/api/setting/getPublicInfo", nil, &info); err != nil {
		return "", err
	}
	if rawText(info.AdministratorInfo.LoginCode) != "0" {
		return "", errors.New("验证码已开启或状态未知，请在后台正常登录并配置会话令牌")
	}
	block, _ := pem.Decode([]byte(info.AdministratorInfo.RsaPublicKey))
	if block == nil {
		return "", errors.New("未读取到管理员登录公钥")
	}
	key, _ := x509.ParsePKIXPublicKey(block.Bytes)
	pub, _ := key.(*rsa.PublicKey)
	if pub == nil {
		pub, _ = x509.ParsePKCS1PublicKey(block.Bytes)
	}
	if pub == nil {
		return "", errors.New("公钥格式无法识别")
	}
	payload := map[string]string{}
	for field, val := range map[string]string{"account": c.AdminAccount, "password": password} {
		if val == "" {
			return "", errors.New("请填写管理员账号和密码")
		}
		// 与产品登录页面的 forge RSA-OAEP 默认参数一致。
		enc, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, []byte(strings.ReplaceAll(url.QueryEscape(val), "+", "%20")), nil)
		if err != nil {
			return "", errors.New("管理员登录字段加密失败")
		}
		payload[field] = base64.StdEncoding.EncodeToString(enc)
	}
	body, _ := json.Marshal(payload)
	var resp struct {
		Code, FactorAuth json.RawMessage
		Token            string
		UserInfo         struct{ Username string }
	}
	if err = request("/backend/api/login", body, &resp); err != nil {
		return "", err
	}
	switch rawText(resp.FactorAuth) {
	case "", "false", "0", "null":
	default:
		return "", errors.New("需完成管理员二次验证，请使用后台登录后的会话令牌")
	}
	if rawText(resp.Code) == "301" {
		return "", errors.New("后台要求先修改管理员密码（301），未改密或重试。可使用已授权会话令牌")
	}
	if rawText(resp.Code) != "0" || resp.Token == "" {
		return "", fmt.Errorf("后台登录未成功，业务码 %s，未重试", dash(rawText(resp.Code)))
	}
	if resp.UserInfo.Username != "" && !strings.EqualFold(resp.UserInfo.Username, c.AdminAccount) {
		return "", errors.New("后台返回的管理员与指定身份不同")
	}
	return resp.Token, nil
}

type clockRunner interface {
	run(context.Context, string) ([]byte, error)
}

func syncClock(ctx context.Context, r clockRunner, now func() time.Time) (string, error) {
	read := func() (int64, error) {
		raw, err := r.run(ctx, "date +%s")
		if err != nil {
			return 0, err
		}
		return strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	}
	before, err := read()
	if err != nil {
		return "", err
	}
	target := now().Unix()
	drift := before - target
	if drift > 2 || drift < -2 {
		if _, err = r.run(ctx, "date -u -s @"+strconv.FormatInt(target, 10)+" +%s"); err != nil {
			return "", errors.New("服务器校时失败，请检查 SSH 账号校时权限")
		}
	}
	after, err := read()
	if err != nil {
		return "", err
	}
	delta := after - now().Unix()
	if delta > 2 || delta < -2 {
		return "", fmt.Errorf("校时后仍偏差 %d 秒", delta)
	}
	return fmt.Sprintf("按运行机时钟核对，原偏差 %d 秒，复查偏差 %d 秒，服务器时间 %s", drift, delta, time.Unix(after, 0).Format(time.RFC3339)), nil
}
func syncTestServer(ctx context.Context, c config, result *report) bool {
	host, _, err := net.SplitHostPort(c.SSHAddress)
	base, e := portalAddress(c.AdminURL)
	if err != nil || e != nil || !strings.EqualFold(host, base.Hostname()) {
		result.add("ENV-12", "服务器校时", "BLOCKED", "SSH 和管理端必须指向同一主机")
		return false
	}
	r, err := openRemote(c)
	if err != nil {
		result.add("ENV-12", "服务器校时", "BLOCKED", err.Error())
		return false
	}
	defer r.client.Close()
	if !preflight(ctx, r, c, result) {
		return false
	}
	note, err := syncClock(ctx, r, time.Now)
	if err != nil {
		result.add("ENV-12", "服务器校时", "BLOCKED", err.Error())
		return false
	}
	result.add("ENV-12", "服务器校时", "PASS", note)
	return true
}

func checkDrift(ctx context.Context, r clockRunner, result *report) {
	data, err := r.run(ctx, "date +%s")
	stamp, parseErr := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil || parseErr != nil {
		result.add("ENV-13", "结束时差", "BLOCKED", "未能回读服务器时间")
		return
	}
	delta := stamp - time.Now().Unix()
	status := "PASS"
	if delta > 2 || delta < -2 {
		status = "FAIL"
	}
	result.add("ENV-13", "结束时差", status, fmt.Sprintf("服务器相对运行机偏差 %+d 秒，容差 2 秒。未修改时间同步服务。", delta))
}
