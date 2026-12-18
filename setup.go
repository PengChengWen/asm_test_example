package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func sceneID(ctx context.Context, c config) (string, error) {
	raw, e := adminPOST(ctx, c, "/backend/api/list", map[string]any{"mod": "regulation", "tradeCode": "scene_list", "menuId": 2001, "pageSize": 500})
	if e != nil {
		return "", e
	}
	var list struct {
		Data []struct {
			SceneID   json.RawMessage
			SceneName string
		}
	}
	if json.Unmarshal(raw, &list) != nil || list.Data == nil {
		return "", errors.New("场景列表不可读")
	}
	for _, row := range list.Data {
		if row.SceneName == c.SceneName {
			return rawText(row.SceneID), nil
		}
	}
	return "", nil
}
func createScene(ctx context.Context, c config, r *report) {
	fail := func(msg string) { r.add("SCN-01", "创建专用场景", "BLOCKED", msg) }
	if !strings.HasPrefix(c.SceneName, "asmtest-") || c.ScenePriority < 101 || c.ScenePriority > 1999 {
		fail("请提供 asmtest- 开头的 sceneName 及 101 至 1999 之间的 scenePriority")
		return
	}
	id, e := sceneID(ctx, c)
	if e == nil && positiveID.MatchString(id) && r.Mode == "all" {
		verifyScene(ctx, c, r, id, "复核已有专用场景")
		return
	}
	if e != nil || id != "" {
		fail("场景列表不可用或已存在同名场景，不覆盖")
		return
	}
	body := map[string]any{"SceneName": c.SceneName, "Priority": c.ScenePriority, "IsEnable": 0, "userType": 1, "isAll": 0, "register": 1, "access": 1, "audit": 1, "guestEntry": 0, "ApplyObject": []map[string]any{{"ApplyType": 5, "ApplyValue": []string{c.DeviceID}}}, "serverRange": "all", "allocationRegion": []string{}}
	for _, k := range strings.Fields("auth agent installClientFirst policy beforeRegion afterRegion") {
		v := c.ExpectedScene[k]
		if v == "" {
			fail("缺少 expectedScene." + k)
			return
		}
		if strings.HasSuffix(k, "Region") {
			body[k] = strings.Split(v, ",")
		} else {
			body[k] = v
		}
	}
	raw, e := adminPOST(ctx, c, "/backend/api/scence", body)
	var reply struct{ Code json.RawMessage }
	if e != nil || json.Unmarshal(raw, &reply) != nil || rawText(reply.Code) != "0" {
		fail(fmt.Sprintf("创建未获确认，先回查 %s。%v", c.SceneName, e))
		return
	}
	id, e = sceneID(ctx, c)
	if e != nil || !positiveID.MatchString(id) {
		fail("已提交，无法回读场景 ID，请核对 " + c.SceneName)
		return
	}
	verifyScene(ctx, c, r, id, "创建并回读专用场景")
}
func verifyScene(ctx context.Context, c config, r *report, id, label string) {
	fail := func(msg string) { r.add("SCN-01", label, "BLOCKED", msg) }
	raw, e := adminPOST(ctx, c, "/backend/api/scence/"+id, nil)
	var m map[string]json.RawMessage
	if e != nil || json.Unmarshal(raw, &m) != nil {
		fail("无法回读场景 " + id)
		return
	}
	var targets []struct{ ApplyType, ApplyValue json.RawMessage }
	json.Unmarshal(m["ApplyObject"], &targets)
	if len(targets) != 1 || rawText(targets[0].ApplyType) != "5" || rawText(targets[0].ApplyValue) != c.DeviceID || rawText(m["IsEnable"]) != "0" || rawText(m["IsAll"]) != "0" {
		r.add("SCN-01", "专用场景范围", "FAIL", "请核对场景 ID="+id)
		return
	}
	for _, k := range strings.Fields("auth agent installClientFirst policy beforeRegion afterRegion") {
		v, ok := c.ExpectedScene[k]
		if !ok {
			fail("缺少预期 " + k)
			return
		}
		if rawText(m[k]) != v {
			r.add("SCN-01", "场景回读", "FAIL", "ID="+id+" 参数不符 "+k)
			return
		}
	}
	r.add("SCN-01", label, "PASS", fmt.Sprintf("%s，ID=%s，仅设备 %s，已禁用，%v", c.SceneName, id, c.DeviceID, c.ExpectedScene))
}

func installAgent(ctx context.Context, c config, r *report) {
	fail := func(s string) { r.add("CLI-02", "安装客户端", "BLOCKED", s) }
	status, e := deviceState(ctx, c)
	if e != nil || status.InstallClient || status.AgentVersion != "" {
		fail("设备状态未知或已安装，跳过安装")
		return
	}
	if !filepath.IsAbs(c.InstallerPath) || !strings.EqualFold(filepath.Ext(c.InstallerPath), ".exe") || len(c.InstallerSHA256) != 64 {
		fail("请填写本机 EXE 安装包绝对路径和 SHA256")
		return
	}
	f, e := os.Open(c.InstallerPath)
	if e != nil {
		fail(e.Error())
		return
	}
	defer f.Close()
	hash := sha256.New()
	_, e = io.Copy(hash, f)
	if e != nil || !strings.EqualFold(fmt.Sprintf("%x", hash.Sum(nil)), c.InstallerSHA256) {
		fail("安装包摘要不匹配")
		return
	}
	if e = exec.CommandContext(ctx, c.InstallerPath, c.InstallerArgs...).Run(); e != nil {
		fail(e.Error())
		return
	}
	for {
		s, e := deviceState(ctx, c)
		if e == nil && s.InstallClient && s.Online && s.AgentVersion != "" {
			v, msg := deployVerdict(s, c.ExpectedAgentVersion)
			r.add("CLI-02", "安装后上线与版本", v, msg)
			return
		}
		select {
		case <-ctx.Done():
			fail("未等到安装后上线")
			return
		case <-time.After(time.Duration(c.PollSeconds) * time.Second):
		}
	}
}
