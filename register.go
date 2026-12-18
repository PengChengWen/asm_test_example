package main

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// portalJSONPath 是 Portal 网页接口前缀；页面会按浏览器 UA 选择 windows/mac/linux。
const portalJSONPath = "/access/1.0/windows/json/"

var portalClean = regexp.MustCompile(`[^0-9a-zA-Z=\&\(\)\/\.\?\_'\"<>]`)

type portalEnvelope struct {
	Errcode json.RawMessage `json:"errcode"`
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
	if rawText(envelope.Errcode) != "0" {
		message := envelope.Errmsg
		if message == "" {
			message = "错误码 " + rawText(envelope.Errcode)
		}
		return envelope, errors.New(message)
	}
	return envelope, nil
}

func rawText(raw json.RawMessage) string {
	return strings.Trim(strings.TrimSpace(string(raw)), "\x22")
}

type portalRegInfo struct {
	DeviceInfo struct {
		DeviceID, Registered, DepartID json.RawMessage
		UserName                       string
	}
	RegConfig map[string][]struct {
		Column, Title string
		Select        json.RawMessage
	}
}

type portalDepart struct {
	DepartID                  json.RawMessage
	DepartName, AllDepartName string
}

func pickDepartment(list []portalDepart, wanted string) (string, error) {
	wanted = strings.Trim(strings.TrimSpace(wanted), "/")
	if wanted == "" {
		return "", errors.New("请配置注册部门或所属部门")
	}
	id := ""
	for _, d := range list {
		key := rawText(d.DepartID)
		if !positiveID.MatchString(key) {
			continue
		}
		if wanted != key && wanted != d.DepartName && wanted != strings.Trim(d.AllDepartName, "/") {
			continue
		}
		if id != "" && id != key {
			return "", errors.New("注册部门重名，请填写完整部门路径或 ID")
		}
		id = key
	}
	if id == "" {
		return "", errors.New("Portal 可选部门中找不到 " + wanted)
	}
	return id, nil
}

func registrationInfo(ctx context.Context, b *edge, c config, p authProfile) (portalRegInfo, error) {
	var info portalRegInfo
	u, err := portalAddress(p.PortalURL)
	if err != nil {
		return info, err
	}
	if err = b.checkOrigin(ctx, u); err != nil {
		return info, err
	}
	v, err := portalCall(ctx, b, "device/reginfo", [][2]string{{"DeviceID", c.DeviceID}, {"IsGuest", "0"}})
	if err != nil {
		return info, err
	}
	if json.Unmarshal(v.Data, &info) != nil || rawText(info.DeviceInfo.DeviceID) != c.DeviceID {
		return info, errors.New("注册信息未返回匹配的设备 ID")
	}
	return info, nil
}

// Check the same device, source IP, identity, authentication time and scene
// immediately before each write. Never approve by device ID alone.
func registrationState(ctx context.Context, b *edge, c config, p authProfile, session onlineSession) (string, error) {
	wait, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	last := ""
	for {
		state, retry, err := readRegistration(wait, b, c, p, session)
		if !retry {
			return state, err
		}
		if err.Error() != last {
			last = err.Error()
			fmt.Fprintln(console, "REG-01 等待注册状态同步："+last)
		}
		select {
		case <-wait.Done():
			return "", fmt.Errorf("等待注册状态同步超时：%s", last)
		case <-time.After(800 * time.Millisecond):
		}
	}
}

func readRegistration(ctx context.Context, b *edge, c config, p authProfile, session onlineSession) (string, bool, error) {
	raw, err := adminPOST(ctx, c, "/backend/api/device/currentStatus", map[string]string{"DeviceId": c.DeviceID})
	if err != nil {
		return "", true, err
	}
	now, err := decodeSession(raw, c)
	if err != nil {
		return "", false, err
	}
	var state struct{ Registered, SceneID json.RawMessage }
	if err = json.Unmarshal(raw, &state); err != nil {
		return "", false, err
	}
	if now.UserName == "" || now.AuthTime == "" || now.AuthType == "" {
		return "", true, errors.New("当前设备的认证信息暂不完整")
	}
	if !now.matches(p) || now.AuthType != session.AuthType {
		return "", false, errors.New("当前账号或认证来源已改变，未执行审核")
	}
	if now.AuthTime != session.AuthTime {
		return "", false, fmt.Errorf("认证时间已变化 %s → %s，未继续审核", session.AuthTime, now.AuthTime)
	}
	if scene := rawText(state.SceneID); scene != session.Scope.Scene || !positiveID.MatchString(scene) {
		return "", true, fmt.Errorf("场景 ID 当前为 %s，等待本轮场景 %s", scene, session.Scope.Scene)
	}
	if v := rawText(state.Registered); v != "" && v != "null" {
		return v, false, nil
	}
	// Some ASM versions omit Registered in currentStatus. The Portal reads
	// TComputer.Registered for the same verified device.
	info, err := registrationInfo(ctx, b, c, p)
	if err != nil {
		return "", false, err
	}
	return rawText(info.DeviceInfo.Registered), false, nil
}

func registrationFields(ctx context.Context, b *edge, c config, info portalRegInfo) (string, string, error) {
	name := strings.TrimSpace(c.RegisterRealName)
	if name == "" {
		name = defaultRegisterRealName
	}
	if len([]rune(name)) > 16 {
		return "", "", errors.New("设备使用人姓名不能超过 16 个字符")
	}
	fields := info.RegConfig["zh"]
	if len(fields) == 0 {
		fields = info.RegConfig["en"]
	}
	if len(fields) == 0 {
		return "", "", errors.New("注册表单为空，未提交")
	}
	values := map[string]string{"RequireUser": name, "RequireDep": c.RegisterDepartment, "RequireTel": c.RegisterPhone, "RequireMail": c.RegisterEmail, "RequireRem": c.RegisterRemark}
	if values["RequireDep"] == "" {
		values["RequireDep"] = c.LocalUserDepartment
	}
	needDep := false
	for _, f := range fields {
		if f.Column == "RequireDep" {
			needDep = true
		}
		if rawText(f.Select) == "1" && strings.TrimSpace(values[f.Column]) == "" {
			return "", "", fmt.Errorf("注册必填项未配置或不支持：%s (%s)", f.Title, f.Column)
		}
	}
	if !needDep || values["RequireDep"] == "" {
		return name, "", nil
	}
	v, err := portalCall(ctx, b, "depart/tree", nil)
	if err != nil {
		return "", "", fmt.Errorf("读取注册部门失败：%w", err)
	}
	var tree struct{ AllDepart []portalDepart }
	if json.Unmarshal(v.Data, &tree) != nil {
		return "", "", errors.New("部门树返回无法解析")
	}
	id, err := pickDepartment(tree.AllDepart, values["RequireDep"])
	return name, id, err
}

func enrollDevice(parent context.Context, b *edge, c config, p authProfile, session onlineSession, r *report) bool {
	ctx, stop := context.WithTimeout(parent, 60*time.Second)
	defer stop()
	fail := func(reason string) bool {
		if !r.has("REG-01") {
			r.add("REG-01", "设备注册", "BLOCKED", reason)
		}
		r.add("AUD-01", "设备审核", "BLOCKED", reason)
		return false
	}
	device := "设备 " + c.DeviceID
	if !positiveID.MatchString(c.DeviceID) || !session.matches(p) || !localIP(c.SourceIP) {
		return fail("当前终端与认证会话不匹配")
	}
	state, err := registrationState(ctx, b, c, p, session)
	if err != nil {
		return fail(err.Error())
	}
	if state == "1" {
		msg := device + " 已注册，无需重复提交或审核"
		r.add("REG-01", "设备注册", "PASS", msg)
		r.add("AUD-01", "设备审核", "PASS", msg)
		return true
	}
	fmt.Fprintln(console, "REG-01 读取本轮 Portal 设备注册表单")
	info, err := registrationInfo(ctx, b, c, p)
	if err != nil {
		return fail("读取注册信息失败：" + err.Error())
	}
	state = rawText(info.DeviceInfo.Registered)
	if state != "-2" && state != "-1" && state != "0" && state != "1" {
		return fail("不支持自动处理的注册状态 " + state + "，未修改设备")
	}
	name, dep := "", ""
	submitted := false
	if state != "1" {
		name, dep, err = registrationFields(ctx, b, c, info)
		if err != nil {
			return fail(err.Error())
		}
	}
	if state == "-2" || state == "-1" {
		latest, err := registrationState(ctx, b, c, p, session)
		if err != nil {
			return fail(err.Error())
		}
		if latest != state {
			return fail("管理端与 Portal 未注册状态不一致，未提交")
		}
		u, err := portalAddress(p.PortalURL)
		if err != nil || b.checkOrigin(ctx, u) != nil {
			return fail("注册页来源不匹配")
		}
		v, err := portalCall(ctx, b, "register/submit", [][2]string{
			{"depart_id", dep}, {"username", name}, {"tel", c.RegisterPhone}, {"email", c.RegisterEmail},
			{"positions", ""}, {"remark", c.RegisterRemark}, {"device_id", c.DeviceID}, {"sceneId", session.Scope.Scene},
		})
		if err != nil {
			return fail("注册提交失败，未重复提交：" + err.Error())
		}
		var reply struct{ Registered json.RawMessage }
		if json.Unmarshal(v.Data, &reply) != nil {
			return fail("注册响应无法解析")
		}
		state = rawText(reply.Registered)
		if state != "0" && state != "1" {
			return fail("注册未返回待审核或已注册状态，未重复提交")
		}
		submitted = true
	}
	audit := "ASM 已确认注册，无需人工审核"
	if state == "0" {
		r.add("REG-01", "设备注册", "PASS", device+" 已登记，待审核，部门 ID="+dep)
		if c.SkipRegisterAudit {
			return fail("已选择手动审核，未调用后台审批")
		}
		if dep == "" {
			return fail("缺少部门 ID，无法核对待审核申请")
		}
		info, err = registrationInfo(ctx, b, c, p)
		if err != nil {
			return fail(err.Error())
		}
		d := info.DeviceInfo
		if (rawText(d.Registered) != "1" && rawText(d.Registered) != "0") || d.UserName != name || rawText(d.DepartID) != dep {
			return fail("待审申请状态、姓名或部门不匹配，未批准")
		}
		latest, err := registrationState(ctx, b, c, p, session)
		if err != nil {
			return fail(err.Error())
		}
		if latest == "1" {
			audit = "审核前已检测到注册生效，未重复审批"
		} else if latest != "0" || rawText(d.Registered) != "0" {
			return fail("后台未确认待审核，未批准")
		} else {
			fmt.Fprintln(console, "AUD-01 正在审核", device)
			expires := time.Now().Add(4 * time.Hour).Format("2006-01-02 15:04:05")
			raw, err := adminPOST(ctx, c, "/backend/api/old-api", map[string]string{
				"tradecode": "device_audit_sub", "mod": "regulation", "tradetype": "normal", "devid": c.DeviceID,
				"type": "change", "audit_type": "0", "audit_stopdate": expires, "IsTrustDev": "0", "IpMacSet": "0",
			})
			if err != nil {
				return fail("设备审核请求失败：" + err.Error())
			}
			var reply struct{ Code json.RawMessage }
			if json.Unmarshal(raw, &reply) != nil || rawText(reply.Code) != "0" {
				return fail("设备审核未返回成功，未重复提交")
			}
			audit = "管理员审核通过，申请截止 " + expires
		}
	}
	for {
		latest, err := registrationState(ctx, b, c, p, session)
		if err != nil {
			return fail(err.Error())
		}
		if latest == "1" {
			break
		}
		select {
		case <-ctx.Done():
			return fail("超时未确认 Registered=1")
		case <-time.After(time.Second):
		}
	}
	if !r.has("REG-01") {
		msg := device + " 已登记，Registered=1"
		if submitted {
			msg += "，register/submit 已受理，部门 ID=" + dep
		}
		r.add("REG-01", "设备注册", "PASS", msg)
	}
	r.add("AUD-01", "设备审核", "PASS", device+" "+audit+"，已回读 Registered=1")
	// A direct submission does not advance a Portal form's in-memory state.
	u, e := portalAddress(p.PortalURL)
	if e == nil && b.checkOrigin(ctx, u) == nil {
		var form bool
		if b.call(ctx, http.MethodPost, b.session+"/execute/sync", map[string]any{"script": "return /^#\\/access\\/(register|audit)([?\\/]|$)/.test(location.hash)", "args": []string{}}, &form) == nil && form {
			if e = b.call(ctx, http.MethodPost, b.session+"/refresh", map[string]any{}, nil); e != nil {
				fmt.Fprintln(console, "审核后刷新 Portal 失败，继续等待小助手上报")
			}
		}
	}
	return true
}
