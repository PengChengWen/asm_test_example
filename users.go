package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
)

var testAccount = regexp.MustCompile(`^asmtest-[A-Za-z0-9._-]{1,42}$`)

func createUser(ctx context.Context, c config, result *report) {
	password := os.Getenv(c.LocalUserPasswordEnv)
	if c.localSecret != "" {
		password = c.localSecret
	}
	if os.Getenv(c.ClientTokenEnv) == "" {
		if err := createViaAdmin(ctx, c, password, result); err != nil {
			result.add("USR-01", "后台创建临时本地用户", "BLOCKED", err.Error())
		}
		return
	}
	if !testAccount.MatchString(c.Username) || password == "" || c.LocalUserRole == "" || c.LocalUserDepartment == "" || os.Getenv(c.ClientTokenEnv) == "" {
		result.add("USR-01", "后台创建测试用户", "BLOCKED", "需配置 asmtest- 前缀的本地账号、密码引用、角色、部门路径及具备用户管理权限的 ASM 集成令牌")
		return
	}
	id, err := findUser(ctx, c)
	if err != nil {
		result.add("USR-01", "后台创建测试用户", "BLOCKED", "创建前回读失败。"+err.Error())
		return
	}
	if id != "" {
		result.add("USR-01", "后台创建测试用户", "BLOCKED", "同名账号已存在，保留原记录。请按运行编号配置新账号")
		return
	}
	raw, err := adminPOST(ctx, c, "/backend/thirdApi/v1/create-auth-user", map[string]any{"data": []map[string]string{{
		"username": c.Username, "password": password, "role": c.LocalUserRole, "depart": c.LocalUserDepartment,
	}}})
	if err != nil {
		result.add("USR-01", "后台创建测试用户", "BLOCKED", "提交状态未确认，请先回查账号再重试。"+err.Error())
		return
	}
	var response struct{ Data struct{ Success []string } }
	if json.Unmarshal(raw, &response) != nil || len(response.Data.Success) != 1 || !strings.EqualFold(response.Data.Success[0], c.Username) {
		result.add("USR-01", "后台创建测试用户", "FAIL", "API 未确认创建指定账号")
		return
	}
	id, err = findUser(ctx, c)
	if err != nil {
		result.add("USR-01", "后台创建测试用户", "BLOCKED", "API 已确认创建，账号回查失败。"+err.Error())
		return
	}
	if id == "" {
		result.add("USR-01", "后台创建测试用户", "FAIL", "API 已确认创建，账号列表未回读到测试用户")
		return
	}
	result.add("USR-01", "后台创建并回读账号", "PASS", "通过 ASM 接口确认创建且账号列表可查询。用户 ID="+id)
}

func findUser(ctx context.Context, c config) (string, error) {
	const pageSize = 100
	for page := 1; page <= 20; page++ {
		raw, err := adminPOST(ctx, c, "/backend/thirdApi/v1/user-list", map[string]int{"page": page, "page_size": pageSize})
		if err != nil {
			return "", err
		}
		var result struct {
			Data struct {
				List *[]struct {
					UserName string
					ID       json.RawMessage
				}
			}
		}
		if json.Unmarshal(raw, &result) != nil || result.Data.List == nil {
			return "", errors.New("用户列表返回格式异常")
		}
		for _, user := range *result.Data.List {
			if strings.EqualFold(user.UserName, c.Username) {
				id := strings.Trim(string(user.ID), `"`)
				if id == "" || id == "null" {
					return "", errors.New("回读账号缺少用户 ID")
				}
				return id, nil
			}
		}
		if len(*result.Data.List) < pageSize {
			return "", nil
		}
	}
	return "", errors.New("超过用户列表回查上限")
}

// Empty names and non-test names must never cause changes to an existing account.
func prepareLocal(c *config, p *authProfile) {
	if !testAccount.MatchString(p.Username) {
		p.Username = "asmtest-" + hex.EncodeToString(randomBytes(6))
	}
	p.LoginUsername = p.Username
	p.SessionUsername = p.Username
	if os.Getenv(p.PasswordEnv) == "" {
		c.localSecret = "Az8!" + hex.EncodeToString(randomBytes(6))
	}
}
func randomBytes(n int) []byte { buf := make([]byte, n); rand.Read(buf); return buf }

type deptNode struct {
	DepartID   json.RawMessage
	DepartName string
	Child      []deptNode
}

func departmentID(root []deptNode, name string) (string, error) {
	var matches []string
	var walk func([]deptNode, string)
	walk = func(nodes []deptNode, prefix string) {
		for _, n := range nodes {
			full := strings.Trim(prefix+"/"+n.DepartName, "/")
			if full == name || (!strings.Contains(name, "/") && n.DepartName == name) {
				matches = append(matches, rawText(n.DepartID))
			}
			walk(n.Child, full)
		}
	}
	walk(root, "")
	if len(matches) != 1 || !positiveID.MatchString(matches[0]) {
		return "", errors.New("部门未唯一匹配，请核对部门名称或层级路径")
	}
	return matches[0], nil
}

var positiveID = regexp.MustCompile("^[1-9][0-9]*$")

func adminUserID(ctx context.Context, c config) (string, error) {
	raw, err := adminPOST(ctx, c, "/backend/api/users/selectList", map[string]int{"all": 1})
	if err != nil {
		return "", err
	}
	var rows []struct {
		ID       json.RawMessage
		UserName string
	}
	if json.Unmarshal(raw, &rows) != nil || rows == nil {
		return "", errors.New("后台用户清单不可读")
	}
	found := ""
	for _, row := range rows {
		if strings.EqualFold(row.UserName, c.Username) {
			if found != "" || !positiveID.MatchString(rawText(row.ID)) {
				return "", errors.New("同名账号或账号 ID 异常")
			}
			found = rawText(row.ID)
		}
	}
	return found, nil
}
func createViaAdmin(ctx context.Context, c config, password string, r *report) error {
	if !testAccount.MatchString(c.Username) || password == "" || c.LocalUserRole == "" || c.LocalUserDepartment == "" {
		return errors.New("请配置测试账号、角色、部门和密码，认证时勾选自动创建可生成账号密码")
	}
	existing, err := adminUserID(ctx, c)
	if err != nil {
		return err
	}
	if existing != "" {
		return errors.New("同名账号已存在，不修改原记录")
	}
	raw, err := adminPOST(ctx, c, "/backend/api/role/selectList", nil)
	if err != nil {
		return err
	}
	var roles []struct {
		ID       json.RawMessage
		RoleName string
	}
	if json.Unmarshal(raw, &roles) != nil {
		return errors.New("角色列表不可读")
	}
	role := ""
	for _, item := range roles {
		if item.RoleName == c.LocalUserRole {
			if role != "" || !positiveID.MatchString(rawText(item.ID)) {
				return errors.New("角色不唯一或 ID 异常")
			}
			role = rawText(item.ID)
		}
	}
	if role == "" {
		return errors.New("未匹配指定的测试角色")
	}
	raw, err = adminPOST(ctx, c, "/backend/api/departs/list", nil)
	if err != nil {
		return err
	}
	var tree struct {
		Departs        json.RawMessage
		RootDepartName string
	}
	if json.Unmarshal(raw, &tree) != nil {
		return errors.New("部门列表不可读")
	}
	var nodes []deptNode
	if json.Unmarshal(tree.Departs, &nodes) != nil {
		var root deptNode
		if json.Unmarshal(tree.Departs, &root) != nil {
			return errors.New("部门结构不可读")
		}
		nodes = root.Child
	}
	dep, err := departmentID(nodes, strings.TrimPrefix(strings.Trim(c.LocalUserDepartment, "/"), tree.RootDepartName+"/"))
	if err != nil {
		return err
	}
	expires := time.Now().Add(4 * time.Hour).Format("2006-01-02 15:04")
	payload := map[string]any{
		"tradecode": "authuser_add_sub", "mod": "userinfo", "tradetype": "normal", "UserName": c.Username, "Password": password, "Password2": password,
		"RoleID_value": role, "DepartID": dep, "AuthUserType_value": "User", "Dot1xTemplateID": "0", "CreateUser": c.AdminAccount, "LifeTime": "1", "UserLifeTime": expires, "Remark": "ASM local authentication test", "mustChange": "", "isSendSMS": "", "ZtpUser": false, "IsOpenSDCLinkage": "", "IP": "", "Tel": "", "Position": "", "TrueNames": "", "Email": "", "AuthNums": "", "UserBindDevNum": "",
	}
	raw, err = adminPOST(ctx, c, "/backend/api/old-api", payload)
	var reply struct{ Code json.RawMessage }
	if err != nil || json.Unmarshal(raw, &reply) != nil || rawText(reply.Code) != "0" {
		return fmt.Errorf("添加 %s 未获明确成功，未重试，请回查", c.Username)
	}
	id, err := adminUserID(ctx, c)
	if err != nil || id == "" {
		return fmt.Errorf("添加后无法回读 %s，未重试", c.Username)
	}
	raw, err = adminPOST(ctx, c, "/backend/api/users/"+id, nil)
	var user struct {
		UserName         string
		RoleID, DepartID json.RawMessage
	}
	if err != nil || json.Unmarshal(raw, &user) != nil || user.UserName != c.Username || rawText(user.RoleID) != role || rawText(user.DepartID) != dep {
		return fmt.Errorf("%s 已创建，账号或角色部门详情未验证", c.Username)
	}
	r.add("USR-01", "后台创建并回读临时用户", "PASS", fmt.Sprintf("%s，ID=%s，%s，%s，申请截止 %s", c.Username, id, c.LocalUserRole, c.LocalUserDepartment, expires))
	if r.Mode == "all" {
		_, duplicate := adminPOST(ctx, c, "/backend/api/old-api", payload)
		original, lookup := adminUserID(ctx, c)
		switch {
		case duplicate == nil:
			r.add("USR-02", "重复账号", "FAIL", "服务端未拒绝同名申请")
		case lookup != nil || original != id:
			r.add("USR-02", "重复账号", "FAIL", "重复申请后无法确认唯一原账号")
		case errors.Is(duplicate, errDuplicateUser):
			r.add("USR-02", "重复账号", "PASS", "后台明确拒绝重复账号，唯一原账号 ID="+id)
		default:
			r.add("USR-02", "重复账号", "BLOCKED", "无法确认拒绝原因为重名，原账号 ID="+id)
		}
	}
	return nil
}

var errDuplicateUser = errors.New("同类型账户中已存在该账户名")
