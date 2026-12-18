package main

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"time"
)

type portalAPI struct {
	agentPrefix   string
	specialAgent  bool
	client        *http.Client
	origin, token string
	key           *rsa.PublicKey
}

var portalFilter = regexp.MustCompile("[^0-9a-zA-Z=&()/.?_'\"><]")

func (a *portalAPI) request(ctx context.Context, route string, pairs ...string) (map[string]json.RawMessage, error) {
	method := "POST"
	path := "/access/1.0/windows/json/" + route
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
		method = "GET"
	}
	path += sep + fmt.Sprintf("local_lguage_set=zh&cache=%d", time.Now().UnixMilli())
	input, _ := url.QueryUnescape(path)
	var form []string
	for i := 0; i < len(pairs); i += 2 {
		input += "&" + pairs[i] + "=" + pairs[i+1]
		form = append(form, pairs[i]+"="+url.QueryEscape(pairs[i+1]))
	}
	req, e := http.NewRequestWithContext(ctx, method, a.origin+path, strings.NewReader(strings.Join(form, "&")))
	if e != nil {
		return nil, e
	}
	req.Header.Set("Session-Num", fmt.Sprintf("%x", md5.Sum([]byte(portalFilter.ReplaceAllString(input, "")))))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
	req.Header.Set("User-Agent", browserUserAgent)
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("Referer", a.origin+"/access/ui/index.html")
	if a.token != "" {
		req.Header.Set("Web-Token", a.token)
	}
	resp, e := a.client.Do(req)
	if e != nil {
		return nil, e
	}
	defer resp.Body.Close()
	var v struct {
		ErrCode json.RawMessage
		Data    json.RawMessage
	}
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&v) != nil {
		return nil, fmt.Errorf("Portal %s HTTP %d，响应异常", strings.Split(route, "?")[0], resp.StatusCode)
	}
	if rawText(v.ErrCode) != "0" {
		return nil, fmt.Errorf("Portal %s 业务码 %s", strings.Split(route, "?")[0], rawText(v.ErrCode))
	}
	var data map[string]json.RawMessage
	_ = json.Unmarshal(v.Data, &data)
	if s := rawText(data["Token"]); s != "" && s != "null" {
		a.token = s
	}
	return data, nil
}

func openPortalAPI(ctx context.Context, c config, p authProfile) (*portalAPI, error) {
	u, e := portalAddress(p.PortalURL)
	if e != nil {
		return nil, e
	}
	jar, _ := cookiejar.New(nil)
	dial := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(c.SourceIP)}, Timeout: 6 * time.Second}
	a := &portalAPI{origin: u.Scheme + "://" + u.Host, client: &http.Client{Jar: jar, Transport: &http.Transport{DialContext: dial.DialContext}, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	asc := u.Query().Get("ascid")
	bas := u.Query().Get("basip")
	info, e := a.request(ctx, "server/info?basIP="+url.QueryEscape(bas)+"&ascid="+url.QueryEscape(asc)+"&firsturl=&version=6039.3746&agentPromotion=")
	if e != nil {
		return nil, e
	}
	_ = json.Unmarshal(info["winClientNameStr"], &a.agentPrefix)
	a.specialAgent = truthy(info["SpecialInstall"])
	var key string
	json.Unmarshal(info["pubKey"], &key)
	block, _ := pem.Decode([]byte(key))
	if block == nil {
		return nil, errors.New("Portal 未返回 PEM 公钥")
	}
	parsed, _ := x509.ParsePKIXPublicKey(block.Bytes)
	a.key, _ = parsed.(*rsa.PublicKey)
	if a.key == nil {
		a.key, _ = x509.ParsePKCS1PublicKey(block.Bytes)
	}
	if a.key == nil {
		return nil, errors.New("Portal RSA 公钥解析失败")
	}
	dev, e := a.request(ctx, "device/infoprocess", "gettype", "ipgetmac", "basIP", bas, "is_guest", "0", "is_mobile", "0", "UrlAscid", asc)
	if e != nil {
		return nil, e
	}
	if rawText(dev["DeviceID"]) != c.DeviceID {
		return nil, errors.New("Portal 识别的设备与配置不符")
	}
	return a, nil
}
func (a *portalAPI) login(ctx context.Context, c config, p authProfile, password string) error {
	encrypted, e := rsa.EncryptPKCS1v15(rand.Reader, a.key, []byte(password))
	if e != nil {
		return e
	}
	_, e = a.request(ctx, "auth/index", "user_name", base64.StdEncoding.EncodeToString([]byte(p.LoginUsername)), "deviceid", c.DeviceID, "password", base64.StdEncoding.EncodeToString(encrypted), "autoAuth", "0", "type", "User", "from", "browser")
	return e
}
