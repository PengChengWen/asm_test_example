package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestEdgePortalSmoke(t *testing.T) {
	driver := os.Getenv("ASM_EDGE_SMOKE_DRIVER")
	if driver == "" {
		t.Skip("set ASM_EDGE_SMOKE_DRIVER to run an installed Edge")
	}
	const fixture = `<!doctype html><meta charset="utf-8">
<div class="auth-type-tag"><span class="iconfont">&#xe639;</span>用户名密码</div>
<div class="more-auth-type-com">
<div class="type-item" onclick="pick('AD域')"><span title="AD域">AD域</span></div>
<div class="type-item" onclick="pick('飞书认证')"><span title="飞书认证">飞书认证</span></div></div>
<input id="ui-access-auth-input-username"><input id="ui-access-auth-input-password" type="password">
<button id="ui-access-auth-submit" onclick="document.body.dataset.submitted = document.querySelector('input').value">Submit</button>
<div id="feishu_qrcode_login"></div>
<script>function pick(label) {
  document.querySelector('.auth-type-tag').textContent = label;
  if (label === '飞书认证') document.querySelector('#feishu_qrcode_login').appendChild(document.createElement('canvas'));
}</script>`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, fixture)
	}))
	defer server.Close()
	portal, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	browser, err := startEdge(ctx, driver, nil, "--headless=new")
	if err != nil {
		t.Fatal(err)
	}
	defer browser.close()
	for _, tc := range []struct{ id, label string }{{"AUTH-01", "用户名密码"}, {"AUTH-03", "AD域"}, {"AUTH-16", "飞书认证"}} {
		if err := browser.startAuth(ctx, portal, authProfile{OptionLabel: tc.label, LoginUsername: "test-user"}, tc.id, "test-value"); err != nil {
			t.Fatalf("%s: %v", tc.id, err)
		}
		if tc.id == "AUTH-16" {
			continue
		}
		var submitted string
		err := browser.call(ctx, http.MethodPost, browser.session+"/execute/sync", map[string]any{
			"script": `return document.body.dataset.submitted;`, "args": []string{},
		}, &submitted)
		if err != nil || submitted != "test-user" {
			t.Fatalf("%s submit did not reach fixture: %v", tc.id, err)
		}
	}
}

func TestPortalAuthenticationActions(t *testing.T) {
	for _, tc := range []struct {
		id, label string
		want      []string
	}{
		{"AUTH-01", "用户名密码", []string{"username=test-user", "password=test-value", "submit"}},
		{"AUTH-03", "AD域", []string{"username=test-user", "password=test-value", "submit"}},
		{"AUTH-16", "飞书认证", []string{"qr"}},
	} {
		t.Run(tc.id, func(t *testing.T) {
			var seen []string
			const portal = "https://portal.example.test/nac"
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var data map[string]json.RawMessage
				if r.Method == http.MethodPost {
					_ = json.NewDecoder(r.Body).Decode(&data)
				}
				var value any
				switch r.URL.Path {
				case "/session/test/url":
					value = portal
				case "/session/test/execute/sync":
					if strings.Contains(string(data["script"]), "auth-type-tag") {
						var args []string
						_ = json.Unmarshal(data["args"], &args)
						value = len(args) == 1 && args[0] == tc.label
					} else {
						value = false
					}
				case "/session/test/element":
					var selector string
					_ = json.Unmarshal(data["value"], &selector)
					id := strings.TrimPrefix(selector, "#ui-access-auth-input-")
					if strings.Contains(selector, "feishu_qrcode_login") {
						id = "qr"
						seen = append(seen, id)
					}
					value = map[string]string{"element-6066-11e4-a52e-4f735466cecf": id}
				case "/session/test/element/username/value", "/session/test/element/password/value":
					var text string
					_ = json.Unmarshal(data["text"], &text)
					seen = append(seen, strings.Split(r.URL.Path, "/")[4]+"="+text)
				case "/session/test/element/%23ui-access-auth-submit/click", "/session/test/element/#ui-access-auth-submit/click":
					seen = append(seen, "submit")
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"value": value})
			}))
			defer server.Close()
			browser := edge{base: server.URL, session: "/session/test", client: server.Client()}
			configured, err := portalAddress(portal)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if err := browser.startAuth(ctx, configured, authProfile{OptionLabel: tc.label, LoginUsername: "test-user"}, tc.id, "test-value"); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(seen, tc.want) {
				t.Fatalf("actions %v, want %v", seen, tc.want)
			}
		})
	}
}

func TestShowPortalDoesNotSubmitCredentials(t *testing.T) {
	const portal = "https://portal.example.test/nac"
	var actions []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]json.RawMessage
		if r.Method == http.MethodPost {
			_ = json.NewDecoder(r.Body).Decode(&payload)
		}
		var value any
		switch {
		case strings.HasSuffix(r.URL.Path, "/url") && r.Method == http.MethodGet:
			value = portal
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/url"):
			actions = append(actions, "navigate")
		case strings.HasSuffix(r.URL.Path, "/execute/sync"):
			actions = append(actions, "select")
			value = true
		case strings.Contains(r.URL.Path, "/element"):
			actions = append(actions, "element")
			value = map[string]string{"element-6066-11e4-a52e-4f735466cecf": "input"}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"value": value})
	}))
	defer server.Close()
	configured, err := portalAddress(portal)
	if err != nil {
		t.Fatal(err)
	}
	browser := edge{base: server.URL, session: "/session/test", client: server.Client()}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := browser.showPortal(ctx, configured, "指纹"); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(actions, []string{"navigate", "select"}) {
		t.Fatalf("manual portal must only navigate and select, got %v", actions)
	}
}
