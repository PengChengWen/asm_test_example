package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type scriptedSource struct {
	source, scenario string
	polls            atomic.Int32
	cancel           context.CancelFunc
}

func (s *scriptedSource) run(context.Context, string) ([]byte, error) {
	return []byte("2026-12-14"), nil
}
func (s *scriptedSource) policy(context.Context, config) (string, error) {
	if s.scenario == "revoked" && s.polls.Load() == 3 {
		return "DENY", nil
	}
	return "ALLOW", nil
}
func (s *scriptedSource) cursor(_ context.Context, file string) (logCursor, error) {
	return logCursor{file: file}, nil
}
func (s *scriptedSource) next(_ context.Context, c logCursor) (logCursor, string, error) {
	switch c.file {
	case "tas":
		n := s.polls.Add(1)
		if n > 5 {
			s.cancel()
		}
		if n == 2 && s.scenario != "no-tas" {
			event := fmt.Sprintf(`id:"fresh" type:"Auth" data:"[{\"DeviceID\":5,\"Brief\":{\"UserName\":\"tester\",\"Source\":\"%s\"}}]"`, s.source)
			data, _ := json.Marshal(map[string]string{"msg": "receive event", "event": event})
			return c, string(data), nil
		}
	case "broker":
		if s.polls.Load() == 4 && s.scenario != "no-ack" {
			return c, `{"msg":"ack","subscription":"tasservice","eventId":"fresh"}`, nil
		}
		return c, `{"msg":"ack","subscription":"tasservice","eventId":"old"}`, nil
	case "nac":
		n := s.polls.Load()
		if n == 2 || n == 3 {
			return c, fmt.Sprintf("{\"msg\":\"CalculateAll Start\",\"traceid\":\"%d\"}\n{\"msg\":\"CalculateAll Done\",\"traceid\":\"%d\"}", n, n), nil
		}
	}
	return c, "", nil
}

func TestAdmissionPipeline(t *testing.T) {
	for _, tc := range []struct{ id, source, scenario, nac, tas string }{
		{"AUTH-01", "AuthUser", "success", "PASS", "PASS"},
		{"AUTH-03", "AuthAdDomain", "success", "PASS", "PASS"},
		{"AUTH-16", "AuthFeiShu", "success", "PASS", "PASS"},
		{"AUTH-03", "AuthAdDomain", "scene-change", "FAIL", "BLOCKED"},
		{"AUTH-16", "AuthFeiShu", "domain-change", "FAIL", "BLOCKED"},
		{"AUTH-01", "AuthUser", "revoked", "FAIL", "BLOCKED"},
		{"AUTH-03", "AuthAdDomain", "replaced", "FAIL", "BLOCKED"},
		{"AUTH-16", "AuthFeiShu", "no-ack", "PASS", "BLOCKED"},
		{"AUTH-01", "AuthUser", "no-tas", "PASS", "BLOCKED"},
		{"AUTH-01", "AuthUser", "old-only", "PASS", "BLOCKED"},
	} {
		t.Run(tc.id+"/"+tc.scenario, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			s := &scriptedSource{source: tc.source, scenario: tc.scenario, cancel: cancel}
			api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" || r.Header.Get("token") != "fixture" {
					http.Error(w, "bad request", 400)
					return
				}
				var payload map[string]string
				if json.NewDecoder(r.Body).Decode(&payload) != nil || payload["DeviceId"] != "5" {
					http.Error(w, "missing device", 400)
					return
				}
				switch r.URL.Path {
				case "/backend/api/device/currentStatus":
					stamp := 2
					if tc.scenario == "replaced" && s.polls.Load() == 2 {
						stamp++
					}
					scene, domain := 3, 6
					if s.polls.Load() == 2 {
						if tc.scenario == "scene-change" {
							scene++
						}
						if tc.scenario == "domain-change" {
							domain++
						}
					}
					fmt.Fprintf(w, `{"DeviceID":5,"SceneID":%d,"Domain":[{"ID":%d}],"AuthInfo":{"UserName":"tester","AuthType":"%s","AuthTime":%d},"IPAccessInfo":[{"IP":"127.0.0.1","Access":true}]}`, scene, domain, strings.TrimPrefix(tc.source, "Auth"), stamp)
				case "/backend/api/device/sevenDaySatus":
					rows := []map[string]string{}
					ids := []string{"old"}
					if s.polls.Load() > 0 && tc.scenario != "old-only" {
						if tc.scenario != "no-tas" {
							ids = append(ids, "unrelated")
						}
						ids = append(ids, "fresh")
					}
					for _, id := range ids {
						rows = append(rows, map[string]string{"uuID": id, "Type": "Auth", "Brief": fmt.Sprintf(`{"UserName":"tester","Source":"%s"}`, tc.source)})
					}
					json.NewEncoder(w).Encode(map[string]any{"Data": rows})
				case "/backend/api/device/sevenDayDetails":
					if payload["UUID"] != "fresh" {
						http.Error(w, "wrong snapshot", 400)
						return
					}
					fmt.Fprint(w, `{"AgentStatus":{"AuthName":"tester","IPAccess":[{"IP":"127.0.0.2","Access":1},{"IP":"127.0.0.1","Access":0}]}}`)
				default:
					http.NotFound(w, r)
				}
			}))
			defer api.Close()
			pinned := filepath.Join(t.TempDir(), "fixture.pem")
			if err := os.WriteFile(pinned, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}), 0600); err != nil {
				t.Fatal(err)
			}
			target, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer target.Close()
			go func() {
				for {
					conn, err := target.Accept()
					if err != nil {
						return
					}
					conn.Close()
				}
			}()
			t.Setenv("ASM_FIXTURE_TOKEN", "fixture")
			c := config{AdminURL: api.URL, AdminCAFile: pinned, AdminTokenEnv: "ASM_FIXTURE_TOKEN", Username: "tester", DeviceID: "5", SourceIP: "127.0.0.1", TargetIP: "127.0.0.1", TargetPort: target.Addr().(*net.TCPAddr).Port, PollSeconds: 1, NACLogName: "nac", AuthProfiles: map[string]authProfile{tc.id: {Username: "tester"}}}
			profile, _ := loadAuthProfile(c, tc.id)
			dates := []string{"2026-12-14"}
			seen := map[string]bool{}
			if _, err := snapshot(ctx, c, profile, dates, seen, true, nil); err != nil || !seen["old"] {
				t.Fatal(err, seen)
			}
			r := report{Method: tc.id}
			monitorAdmission(ctx, s, c, &r, profile, onlineSession{AuthTime: "1"}, logCursor{file: "tas"}, logCursor{file: "broker"}, dates, seen, 5*time.Millisecond)
			want := map[string]string{tc.id: "PASS", "NAC-01": "PASS", "NAC-02": tc.nac, "TAS-01": tc.tas, "TAS-02": "PASS"}
			if tc.scenario == "old-only" {
				want["TAS-02"] = "BLOCKED"
			}
			if tc.scenario == "revoked" {
				want["OBS-CYCLE-1"] = "PASS"
			}
			if tc.nac == "PASS" {
				want["OBS-CYCLE-1"] = "PASS"
				want["OBS-CYCLE-2"] = "PASS"
			}
			for _, step := range r.Steps {
				if want[step.ID] != step.Status {
					t.Errorf("%s expected %s got %s: %s", step.ID, want[step.ID], step.Status, step.Evidence)
				}
				if step.ID == "TAS-02" && step.Status == "PASS" && !strings.Contains(step.Evidence, "127.0.0.1 为阻断") {
					t.Error(step.Evidence)
				}
				delete(want, step.ID)
			}
			if len(want) > 0 {
				t.Fatal(want)
			}
		})
	}
}

func TestScopeExpectations(t *testing.T) {
	c := config{ExpectedSceneID: "3", ExpectedDomainIDs: "6，0,12"}
	saved := viewOf(c).apply(c)
	want, err := expectedScope(saved)
	if err != nil || want.Scene != "3" || want.Domains != "[0,12,6]" {
		t.Fatal(want, err)
	}
	actual, err := parseScope("03", []string{"12", "6", "0", "6"})
	if err != nil || !actual.matches(want) {
		t.Fatal(actual, err)
	}
	for _, other := range []admissionScope{{"4", actual.Domains}, {"3", "[12,6]"}, {"3", "[]"}, {"3", "[0,12,6,7]"}, {}} {
		if other.matches(want) {
			t.Fatal(other)
		}
	}
	empty, err := expectedScope(config{ExpectedDomainIDs: "[]"})
	if err != nil || !(admissionScope{"3", "[]"}).matches(empty) || actual.matches(empty) {
		t.Fatal(empty, err)
	}
	if _, err := expectedScope(config{ExpectedDomainIDs: "1,,3"}); err == nil {
		t.Fatal("malformed input accepted")
	}
	if _, err := expectedScope(config{ExpectedSceneID: "-1"}); err == nil {
		t.Fatal("negative scene accepted")
	}
	r := report{}
	if verifyContinuity(onlineSession{UserName: "u", AuthTime: "1", AuthType: "User", Allowed: true}, nil, authProfile{SessionUsername: "u"}, onlineSession{UserName: "u", AuthTime: "1", AuthType: "User", Allowed: true, Scope: actual}, &r) || len(r.Steps) != 1 || r.Steps[0].Status != "BLOCKED" {
		t.Fatal(r.Steps)
	}
}

func TestSessionSnapshotTwoLogins(t *testing.T) {
	for _, tc := range []struct {
		name, first, second string
		want                bool
	}{
		{"delayed API", "2026-12-17 16:30:26", "2026-12-17 16:30:41", true},
		{"empty API time", "", "2026-12-17 16:30:41", true},
		{"same second", "2026-12-17 16:30:41", "2026-12-17 16:30:41", false},
		{"no matching time", "2026-12-17 16:30:26", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/backend/api/device/sevenDaySatus":
					rows := []map[string]string{}
					for _, id := range []string{"browser", "api"} {
						rows = append(rows, map[string]string{"uuID": id, "Type": "Auth", "Brief": `{"UserName":"test","Source":"AuthUser"}`})
					}
					json.NewEncoder(w).Encode(map[string]any{"Data": rows})
				case "/backend/api/device/sevenDayDetails":
					var payload map[string]string
					json.NewDecoder(r.Body).Decode(&payload)
					stamp := tc.first
					if payload["UUID"] == "browser" {
						stamp = tc.second
					}
					json.NewEncoder(w).Encode(map[string]any{"AgentStatus": map[string]string{"AuthName": "test", "AuthTime": stamp}})
				default:
					http.NotFound(w, r)
				}
			}))
			defer api.Close()
			pin := filepath.Join(t.TempDir(), "server.pem")
			if e := os.WriteFile(pin, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}), 0600); e != nil {
				t.Fatal(e)
			}
			c := config{DeviceID: "2", AdminURL: api.URL, AdminCAFile: pin, sessionToken: "fixture"}
			p := authProfile{Username: "test", Sources: []string{"AuthUser"}}
			id, _, err := sessionSnapshot(context.Background(), c, p, []string{"2026-12-17"}, nil, map[string]string{"browser": "received", "api": "received"}, "2026-12-17 16:30:41")
			if tc.want && (id != "browser" || err != nil) || !tc.want && (err == nil || id != "") {
				t.Fatalf("id=%q err=%v", id, err)
			}
		})
	}
}
