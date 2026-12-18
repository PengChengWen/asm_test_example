package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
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

func TestPendingRegistration(t *testing.T) {
	for _, tc := range []struct {
		mode    string
		approve bool
	}{
		{"pending", true}, {"mismatched-department", false}, {"changed-account", false}, {"manual", false},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			var state, submits, audits atomic.Int32
			state.Store(-2)
			const stamp = "2026-12-18 13:00:00"
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				send := func(v any) { json.NewEncoder(w).Encode(v) }
				current := state.Load()
				switch req.URL.Path {
				case "/backend/api/device/currentStatus":
					account := "fixture"
					if tc.mode == "changed-account" && current == 0 {
						account = "other"
					}
					send(map[string]any{"DeviceID": 5, "SceneID": 3, "Registered": current, "Domain": []any{}, "AuthInfo": map[string]any{"UserName": account, "AuthType": "User", "AuthTime": stamp}, "IPAccessInfo": []any{map[string]any{"IP": "127.0.0.1", "Access": false}}})
				case "/session/url":
					send(map[string]string{"value": "https://" + req.Host + "/access/"})
				case "/session/execute/sync":
					send(map[string]bool{"value": false})
				case "/session/execute/async":
					var call struct{ Args []string }
					if json.NewDecoder(req.Body).Decode(&call) != nil || len(call.Args) != 3 {
						t.Error("invalid request")
						http.Error(w, "invalid", 400)
						return
					}
					var data any
					switch {
					case strings.Contains(call.Args[0], "device/reginfo"):
						dep := 1
						if tc.mode == "mismatched-department" && current == 0 {
							dep = 2
						}
						data = map[string]any{"deviceInfo": map[string]any{"DeviceID": "5", "Registered": current, "UserName": "测试用户", "DepartID": dep}, "regConfig": map[string]any{"zh": []any{map[string]any{"Column": "RequireDep", "Select": "1"}, map[string]any{"Column": "RequireUser", "Select": "1"}}}}
					case strings.Contains(call.Args[0], "depart/tree"):
						data = map[string]any{"alldepart": []any{map[string]any{"DepartName": "技术部", "DepartID": 1}}}
					case strings.Contains(call.Args[0], "register/submit"):
						values, _ := url.ParseQuery(call.Args[2])
						if values.Get("depart_id") != "1" || values.Get("username") != "测试用户" || values.Get("sceneId") != "3" || values.Get("device_id") != "5" || current != -2 {
							t.Error("wrong registration")
						}
						submits.Add(1)
						state.Store(0)
						data = map[string]int{"Registered": 0}
					default:
						t.Error("unexpected portal request")
					}
					b, _ := json.Marshal(map[string]any{"errcode": 0, "data": data})
					send(map[string]string{"value": "STATUS " + string(b)})
				case "/backend/api/old-api":
					var form map[string]string
					json.NewDecoder(req.Body).Decode(&form)
					until, err := time.ParseInLocation("2006-01-02 15:04:05", form["audit_stopdate"], time.Local)
					if err != nil || time.Until(until) < 239*time.Minute || time.Until(until) > 241*time.Minute || current != 0 || form["devid"] != "5" || form["type"] != "change" || form["tradecode"] != "device_audit_sub" || form["mod"] != "regulation" || form["audit_type"] != "0" || form["IsTrustDev"] != "0" || form["IpMacSet"] != "0" {
						t.Error("wrong approval request")
					}
					audits.Add(1)
					state.Store(1)
					send(map[string]int{"code": 0})
				default:
					t.Error(req.URL.Path)
					http.NotFound(w, req)
				}
			}))
			defer server.Close()
			cert := filepath.Join(t.TempDir(), "test.pem")
			if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
				t.Fatal(err)
			}
			c := config{AdminURL: server.URL, AdminCAFile: cert, sessionToken: "fixture", DeviceID: "5", SourceIP: "127.0.0.1", LocalUserDepartment: "技术部", SkipRegisterAudit: tc.mode == "manual"}
			p := authProfile{SessionUsername: "fixture", Sources: []string{"AuthUser"}, PortalURL: server.URL}
			s := onlineSession{UserName: "fixture", AuthTime: stamp, AuthType: "User", Scope: admissionScope{Scene: "3"}}
			r := &report{}
			ok := enrollDevice(context.Background(), &edge{client: server.Client(), base: server.URL, session: "/session"}, c, p, s, r)
			if ok != tc.approve || submits.Load() != 1 || audits.Load() > 1 || (audits.Load() == 1) != tc.approve || passed(r, "AUD-01") != tc.approve {
				t.Fatal(r.Steps)
			}
		})
	}
}
