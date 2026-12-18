package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fakeClock struct {
	epoch  int64
	writes int
}

func (f *fakeClock) run(_ context.Context, cmd string) ([]byte, error) {
	if cmd == "date +%s" {
		return fmt.Appendf(nil, "%d", f.epoch), nil
	}
	if cmd != "date -u -s @200 +%s" {
		return nil, fmt.Errorf("unexpected %s", cmd)
	}
	f.epoch = 200
	f.writes++
	return nil, nil
}
func TestClockSyncOnce(t *testing.T) {
	f := &fakeClock{epoch: 100}
	for i := 0; i < 2; i++ {
		if _, err := syncClock(context.Background(), f, func() time.Time { return time.Unix(200, 0) }); err != nil {
			t.Fatal(err)
		}
	}
	if f.writes != 1 {
		t.Fatal(f.writes)
	}
}
func TestAdminLoginAndCreate(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	var created atomic.Int32
	var loginCount atomic.Int32
	var challenge atomic.Bool
	var change atomic.Bool
	var account string
	var password string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		send := func(obj any) { json.NewEncoder(w).Encode(obj) }
		if r.URL.Path == "/backend/api/setting/getPublicInfo" {
			code := 0
			if challenge.Load() {
				code = 1
			}
			send(map[string]any{"AdministratorInfo": map[string]any{"loginCode": code, "RsaPublicKey": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}))}})
			return
		}
		if r.URL.Path == "/backend/api/login" {
			loginCount.Add(1)
			var form map[string]string
			json.NewDecoder(r.Body).Decode(&form)
			for k, v := range map[string]string{"account": "admin", "password": "模拟 A+b!#"} {
				enc, _ := base64.StdEncoding.DecodeString(form[k])
				raw, e := rsa.DecryptOAEP(sha1.New(), rand.Reader, key, enc, nil)
				val, _ := url.QueryUnescape(string(raw))
				if e != nil || val != v {
					t.Error("login input mismatch")
				}
			}
			if change.Load() {
				fmt.Fprint(w, `{"code":301}`)
				return
			}
			fmt.Fprint(w, `{"code":0,"token":"fixture-secret","userinfo":{"username":"admin"}}`)
			return
		}
		if r.Header.Get("token") != "fixture-secret" {
			http.Error(w, "invalid", 403)
			return
		}
		switch r.URL.Path {
		case "/backend/api/users/selectList":
			if created.Load() == 0 {
				fmt.Fprint(w, "[]")
			} else {
				send([]any{map[string]any{"ID": 7, "UserName": account}})
			}
		case "/backend/api/role/selectList":
			fmt.Fprint(w, `[{"RoleName":"缺省角色","ID":2}]`)
		case "/backend/api/departs/list":
			fmt.Fprint(w, `{"departs":{"child":[{"DepartID":"3","DepartName":"技术部"}]}}`)
		case "/backend/api/old-api":
			var req map[string]any
			json.NewDecoder(r.Body).Decode(&req)
			if req["tradecode"] != "authuser_add_sub" || req["UserName"] != account || req["Password"] != password || req["DepartID"] != "3" || req["RoleID_value"] != "2" || req["LifeTime"] != "1" {
				t.Error("wrong create request")
			}
			created.Add(1)
			fmt.Fprint(w, `{"code":0}`)
		case "/backend/api/users/7":
			send(map[string]any{"UserName": account, "RoleID": 2, "DepartID": 3})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	cert := filepath.Join(t.TempDir(), "leaf.pem")
	os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600)
	c := config{AdminURL: server.URL, AdminCAFile: cert, AdminAccount: "admin", LocalUserDepartment: "技术部", LocalUserRole: "缺省角色"}
	profile := authProfile{Username: "test"}
	prepareLocal(&c, &profile)
	account = profile.Username
	password = c.localSecret
	c.Username = account
	if !testAccount.MatchString(account) || len(password) != 16 {
		t.Fatal("not generated")
	}
	ctx := context.Background()
	c.sessionToken, err = loginASM(ctx, c, "模拟 A+b!#")
	if err != nil {
		t.Fatal(err)
	}
	var report report
	createUser(ctx, c, &report)
	createUser(ctx, c, &report)
	if created.Load() != 1 || report.Steps[0].Status != "PASS" || report.Steps[1].Status != "BLOCKED" {
		t.Fatal(report.Steps)
	}
	data, _ := json.Marshal(report)
	if strings.Contains(string(data), password) || strings.Contains(string(data), c.sessionToken) {
		t.Fatal("secret exposed")
	}
	challenge.Store(true)
	if _, e := loginASM(ctx, c, "模拟 A+b!#"); e == nil || loginCount.Load() != 1 {
		t.Fatal("captcha not respected")
	}
	challenge.Store(false)
	change.Store(true)
	if _, e := loginASM(ctx, c, "模拟 A+b!#"); e == nil || !strings.Contains(e.Error(), "301") || loginCount.Load() != 2 {
		t.Fatal("password change not respected")
	}
}
