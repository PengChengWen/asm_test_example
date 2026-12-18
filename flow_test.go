package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPortalLocalAPI(t *testing.T) {
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Session-Num") == "" {
			t.Error("missing session header")
		}
		switch r.URL.Path {
		case "/access/1.0/windows/json/server/info":
			http.SetCookie(w, &http.Cookie{Name: "test", Value: "ok", Path: "/"})
			json.NewEncoder(w).Encode(map[string]any{"errcode": "0", "data": map[string]string{"pubKey": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}))}})
		case "/access/1.0/windows/json/device/infoprocess":
			fmt.Fprint(w, `{"errcode":0,"data":{"DeviceID":"2"}}`)
		case "/access/1.0/windows/json/auth/index":
			_, e := r.Cookie("test")
			if e != nil || r.FormValue("deviceid") != "2" || r.FormValue("user_name") != "dGVzdA==" {
				t.Error("session or identity mismatch")
			}
			cipher, _ := base64.StdEncoding.DecodeString(r.FormValue("password"))
			plain, e := rsa.DecryptPKCS1v15(rand.Reader, key, cipher)
			if e != nil || string(plain) != "sample" {
				t.Error("password transport")
			}
			fmt.Fprint(w, `{"errcode":0,"data":{}}`)
		default:
			t.Error("unexpected route")
		}
	}))
	defer server.Close()
	c := config{DeviceID: "2", SourceIP: "127.0.0.1"}
	p := authProfile{PortalURL: server.URL, LoginUsername: "test"}
	ctx := context.Background()
	a, e := openPortalAPI(ctx, c, p)
	if e != nil {
		t.Fatal(e)
	}
	if e = a.login(ctx, c, p, "sample"); e != nil {
		t.Fatal(e)
	}
	c.DeviceID = "9"
	if _, e = openPortalAPI(ctx, c, p); e == nil {
		t.Fatal("device mismatch accepted")
	}
}
