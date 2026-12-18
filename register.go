package main

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// portalJSONPath 是 Portal 网页接口前缀；页面会按浏览器 UA 选择 windows/mac/linux。
const portalJSONPath = "/access/1.0/windows/json/"

var portalClean = regexp.MustCompile(`[^0-9a-zA-Z=\&\(\)\/\.\?\_'\"<>]`)
var tradeClean = regexp.MustCompile(`[^0-9a-zA-Z=\&\(\)\/\.\?\_'\"]`)

type portalEnvelope struct {
	Errcode string          `json:"errcode"`
	Errmsg  string          `json:"errmsg"`
	Data    json.RawMessage `json:"data"`
}

// portalCall 在 Portal 页面上下文里调用网页接口。该接口要求：
//  1. Session-Num = md5(URI 去掉主机与非法字符后，再按顺序拼上 POST 参数)；
//  2. 携带页面登录后保存在 localStorage.token 的 Web-Token。
func portalCall(ctx context.Context, browser *edge, endpoint string, params [][2]string) (portalEnvelope, error) {
	ms := fmt.Sprintf("%d", time.Now().UnixMilli())
	path := portalJSONPath + endpoint + "?local_lguage_set=zh&cache=" + ms
	signInput := path
	parts := make([]string, 0, len(params))
	for _, p := range params {
		signInput += "&" + p[0] + "=" + p[1]
		parts = append(parts, p[0]+"="+url.QueryEscape(p[1]))
	}
	sum := md5.Sum([]byte(portalClean.ReplaceAllString(signInput, "")))
	sessionNum := hex.EncodeToString(sum[:])
	body := strings.Join(parts, "&")
	script := `const done = arguments[arguments.length - 1];
const h = {'Session-Num': arguments[1], 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8', 'X-Requested-With': 'XMLHttpRequest'};
if (localStorage.token) h['Web-Token'] = localStorage.token;
if (localStorage['DEVICE_DISKID']) h['Device-DiskId'] = localStorage['DEVICE_DISKID'];
if (localStorage.TRACE_ID) h['X-TRACE-ID'] = localStorage.TRACE_ID;
fetch(arguments[0], {method: 'POST', credentials: 'include', headers: h, body: arguments[2]})
  .then(r => r.text()).then(t => done('STATUS ' + t)).catch(e => done('ERR ' + e));`
	var out string
	if err := browser.call(ctx, http.MethodPost, browser.session+"/execute/async", map[string]any{
		"script": script, "args": []string{path, sessionNum, body},
	}, &out); err != nil {
		return portalEnvelope{}, err
	}
	if !strings.HasPrefix(out, "STATUS ") {
		return portalEnvelope{}, errors.New("Portal 页面请求失败")
	}
	raw := strings.TrimPrefix(out, "STATUS ")
	var envelope portalEnvelope
	if err := json.Unmarshal([]byte(raw), &envelope); err != nil {
		return portalEnvelope{}, errors.New("Portal 接口返回无法解析")
	}
	if envelope.Errcode != "0" {
		message := envelope.Errmsg
		if message == "" {
			message = "错误码 " + envelope.Errcode
		}
		return envelope, errors.New(message)
	}
	return envelope, nil
}

type portalDeviceInfo struct {
	Registered    json.RawMessage `json:"Registered"`
	UserName      string          `json:"UserName"`
	DepartName    string          `json:"DepartName"`
	AllDepartName string          `json:"AllDepartName"`
	DeviceID      json.RawMessage `json:"DeviceID"`
}

type portalRegField struct {
	Column    string `json:"Column"`
	Select    string `json:"Select"`
	Title     string `json:"Title"`
	InputType string `json:"InputType"`
}

type portalRegInfo struct {
	DeviceInfo portalDeviceInfo            `json:"deviceInfo"`
	RegConfig  map[string][]portalRegField `json:"regConfig"`
}

func rawText(raw json.RawMessage) string {
	return strings.Trim(strings.TrimSpace(string(raw)), `"`)
}

func isRegistered(raw json.RawMessage) string {
	return rawText(raw)
}

// lookupDeviceRegistration 轮询 Portal 注册接口，等待页面完成登录后进入设备注册阶段。
func lookupDeviceRegistration(ctx context.Context, browser *edge, c config) (portalRegInfo, error) {
	var info portalRegInfo
	err := waitFor(ctx, func() error {
		envelope, err := portalCall(ctx, browser, "device/reginfo", [][2]string{{"DeviceID", c.DeviceID}, {"IsGuest", "0"}})
		if err != nil {
			return err
		}
		if err := json.Unmarshal(envelope.Data, &info); err != nil {
			return err
		}
		return nil
	})
	return info, err
}

type portalDepart struct {
	UpID          string `json:"UpID"`
	DepartID      string `json:"DepartID"`
	AllDepartID   string `json:"AllDepartID"`
	DepartName    string `json:"DepartName"`
	AllDepartName string `json:"AllDepartName"`
}

func pickDepartment(list []portalDepart, wanted string) (portalDepart, bool) {
	if len(list) == 0 {
		return portalDepart{}, false
	}
	if wanted = strings.TrimSpace(wanted); wanted != "" {
		for _, item := range list {
			if item.DepartID == wanted || item.DepartName == wanted || item.AllDepartName == wanted {
				return item, true
			}
		}
	}
	best := list[0]
	bestDepth := strings.Count(best.AllDepartID, "/")
	for _, item := range list[1:] {
		if depth := strings.Count(item.AllDepartID, "/"); depth >= bestDepth {
			best, bestDepth = item, depth
		}
	}
	return best, true
}

// submitDeviceRegistration 在 Portal 页面上完成设备注册表单提交。
func submitDeviceRegistration(ctx context.Context, browser *edge, c config, info portalRegInfo) (string, error) {
	registered := isRegistered(info.DeviceInfo.Registered)
	if registered == "1" {
		return "1", nil
	}
	if registered == "0" {
		return "0", nil
	}
	// 注册项为空说明当前场景不要求注册表单，直接交给后续审核判断。
	if len(info.RegConfig["zh"]) == 0 && len(info.RegConfig["en"]) == 0 {
		return registered, nil
	}
	fields := info.RegConfig["zh"]
	if len(fields) == 0 {
		fields = info.RegConfig["en"]
	}
	needDepart := false
	for _, field := range fields {
		if field.Column == "RequireDep" {
			needDepart = true
		}
	}
	var depart portalDepart
	if needDepart {
		envelope, err := portalCall(ctx, browser, "depart/tree", nil)
		if err != nil {
			return registered, errors.New("读取部门树失败：" + err.Error())
		}
		var tree struct {
			AllDepart []portalDepart `json:"alldepart"`
		}
		if err := json.Unmarshal(envelope.Data, &tree); err != nil {
			return registered, errors.New("部门树返回无法解析")
		}
		var ok bool
		if depart, ok = pickDepartment(tree.AllDepart, c.RegisterDepartment); !ok {
			return registered, errors.New("Portal 未返回可用部门")
		}
	}
	realName := strings.TrimSpace(c.RegisterRealName)
	if realName == "" {
		realName = "测试用户"
	}
	scene, err := deviceScene(ctx, c)
	if err != nil {
		return registered, errors.New("读取设备场景失败：" + err.Error())
	}
	params := [][2]string{
		{"depart_id", depart.DepartID},
		{"username", realName},
		{"tel", c.RegisterPhone},
		{"email", c.RegisterEmail},
		{"positions", ""},
		{"remark", c.RegisterRemark},
		{"device_id", c.DeviceID},
		{"sceneId", scene},
	}
	envelope, err := portalCall(ctx, browser, "register/submit", params)
	if err != nil {
		return registered, errors.New("提交设备注册失败：" + err.Error())
	}
	var result struct {
		Registered json.RawMessage `json:"Registered"`
		UserName   string          `json:"UserName"`
		DepartName string          `json:"DepartName"`
	}
	if err := json.Unmarshal(envelope.Data, &result); err != nil {
		return registered, errors.New("设备注册返回无法解析")
	}
	state := isRegistered(result.Registered)
	if state == "" {
		return state, errors.New("设备注册返回缺少状态")
	}
	return state, nil
}

func deviceScene(ctx context.Context, c config) (string, error) {
	data, err := adminPOST(ctx, c, "/backend/api/device/currentStatus", map[string]string{"DeviceId": c.DeviceID})
	if err != nil {
		return "", err
	}
	var current struct {
		SceneID json.RawMessage
	}
	if err := json.Unmarshal(data, &current); err != nil {
		return "", err
	}
	scene := rawText(current.SceneID)
	if scene == "" || scene == "null" {
		return "", errors.New("设备状态未返回 SceneID")
	}
	return scene, nil
}

// tradePOST 调用管理后台旧版交易接口 /phpdir/trade.php，按旧版 CSRF 规则附带 Session-Num。
func tradePOST(ctx context.Context, c config, tradecode, mod string, params [][2]string) (string, error) {
	base, err := url.Parse(c.AdminURL)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil {
		return "", errors.New("需配置受信任 HTTPS 管理地址")
	}
	token := c.managementToken()
	if token == "" {
		return "", errors.New("管理端令牌环境变量未配置")
	}
	login := strings.TrimSpace(c.AdminAccount)
	if login == "" {
		login = defaultAdminAccount
	}
	all := append([][2]string{{"login", login}, {"token", token}}, params...)
	query := "/phpdir/trade.php?tradecode=" + tradecode + "&mod=" + mod + "&tradetype=normal"
	signInput := query
	parts := make([]string, 0, len(all))
	for _, p := range all {
		signInput += "&" + p[0] + "=" + p[1]
		parts = append(parts, p[0]+"="+url.QueryEscape(p[1]))
	}
	cleaned := tradeClean.ReplaceAllString(signInput, "")
	if len(cleaned) > 10000 {
		cleaned = cleaned[:10000]
	}
	sum := md5.Sum([]byte(cleaned))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base.Scheme+"://"+base.Host+query, bytes.NewBufferString(strings.Join(parts, "&")))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json, text/javascript, */*; q=0.01")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("User-Agent", browserUserAgent)
	req.Header.Set("Referer", strings.TrimRight(c.AdminURL, "/")+"/admin/")
	req.Header.Set("Session-Num", hex.EncodeToString(sum[:]))
	client, err := adminClient(c)
	if err != nil {
		return "", err
	}
	res, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("管理端交易接口 HTTP %d", res.StatusCode)
	}
	var reply struct{ Status, Info string }
	if err := json.Unmarshal(data, &reply); err != nil {
		return "", errors.New("管理端交易接口返回无法解析")
	}
	if reply.Status != "y" {
		info := strings.TrimSpace(reply.Info)
		if info == "" {
			info = "未说明原因"
		}
		return "", errors.New(info)
	}
	return reply.Info, nil
}

func registeredState(ctx context.Context, c config) (string, error) {
	data, err := adminPOST(ctx, c, "/backend/api/device/currentStatus", map[string]string{"DeviceId": c.DeviceID})
	if err != nil {
		return "", err
	}
	var current struct{ Registered json.RawMessage }
	if err := json.Unmarshal(data, &current); err != nil {
		return "", err
	}
	return rawText(current.Registered), nil
}

// enrollDevice 处理认证后 Portal 跳转到的设备注册页，并在需要时到管理后台完成设备审核。
// 该步骤只补全环境，不阻塞认证结果本身：失败时记录 BLOCKED，后续仍继续观察认证会话。
func enrollDevice(ctx context.Context, browser *edge, c config, result *report) {
	waitCtx, cancel := context.WithTimeout(ctx, 50*time.Second)
	defer cancel()
	info, err := lookupDeviceRegistration(waitCtx, browser, c)
	if err != nil {
		// 部分场景认证后不会进入注册流程，也拿不到注册接口数据，此时交由后续认证会话判断。
		return
	}
	state := isRegistered(info.DeviceInfo.Registered)
	if state == "1" {
		result.add("REG-01", "设备注册", "PASS", "设备已注册（Registered=1），无需重复登记")
		return
	}
	if state != "0" {
		state, err = submitDeviceRegistration(waitCtx, browser, c, info)
		if err != nil {
			result.add("REG-01", "设备注册", "BLOCKED", err.Error())
			return
		}
	}
	if state == "0" {
		result.add("REG-01", "设备注册", "PASS", fmt.Sprintf("已提交设备注册，使用人=%s，当前待管理员审核（Registered=0）", nonEmpty(c.RegisterRealName, "测试用户")))
	} else if state == "1" {
		result.add("REG-01", "设备注册", "PASS", "设备注册后已自动通过（Registered=1）")
	}
	if c.SkipRegisterAudit || state == "1" {
		return
	}
	if state != "0" {
		return
	}
	infoText, err := tradePOST(ctx, c, "device_audit_sub", "regulation", [][2]string{
		{"devid", c.DeviceID}, {"type", "change"}, {"audit_type", "1"}, {"IsTrustDev", "0"}, {"IpMacSet", "0"},
	})
	if err != nil {
		result.add("AUD-01", "设备审核", "BLOCKED", "管理后台设备审核未通过："+err.Error())
		return
	}
	approved := false
	checkCtx, stop := context.WithTimeout(ctx, 15*time.Second)
	defer stop()
	_ = waitFor(checkCtx, func() error {
		registered, err := registeredState(checkCtx, c)
		if err == nil && registered == "1" {
			approved = true
			return nil
		}
		if err != nil {
			return err
		}
		return errors.New("设备审核状态尚未生效")
	})
	if !approved {
		result.add("AUD-01", "设备审核", "BLOCKED", "已调用设备审核但管理端状态未变为已注册")
		return
	}
	evidence := strings.TrimSpace(infoText)
	if evidence == "" {
		evidence = "管理后台设备审核通过（Registered=1）"
	}
	result.add("AUD-01", "设备审核", "PASS", evidence)
}

func nonEmpty(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}
