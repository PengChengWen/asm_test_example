package main

import (
	"context"
	"strings"
	"testing"
)

func TestAllCatalogOnLoginBlock(t *testing.T) {
	r := execute(context.Background(), config{}, options{Mode: "all"})
	if exitCode(r) != 2 || !r.has("ENV-11") {
		t.Fatal("missing login diagnosis")
	}
	for _, line := range strings.Split(strings.TrimSpace(catalog), "\n")[1:] {
		id := strings.Split(line, ",")[0]
		if !r.has(id) {
			t.Fatal(id)
		}
	}
	for _, s := range r.Steps {
		if s.Status == "NOT_RUN" || s.Evidence == "" {
			t.Fatal(s)
		}
	}
}

func TestAllUIConfig(t *testing.T) {
	c, err := mergeUIConfig(config{}, []byte(`{"sceneName":"asmtest-demo","scenePriority":1041,"logoutBeforeAuth":true,"adminCaFile":"server.pem","sceneValues":"{\"auth\":\"1\"}"}`))
	if err != nil || c.SceneName != "asmtest-demo" || c.ScenePriority != 1041 || !c.LogoutBeforeAuth || c.AdminCAFile != "server.pem" || c.ExpectedScene["auth"] != "1" {
		t.Fatal(err)
	}
	if viewOf(c).SceneName != c.SceneName {
		t.Fatal("lost settings")
	}
}

func TestADPrerequisite(t *testing.T) {
	c := config{AdminURL: "https://asm.example:8443", LogoutBeforeAuth: true}
	local := authProfile{Username: "test", PasswordEnv: "TEST_LOCAL_PW"}
	ad := authProfile{Username: "user@example.org", LoginUsername: "user@example.org", OptionLabel: "AD域", PasswordEnv: "TEST_AD_PW", PortalURL: "https://asm.example"}
	t.Setenv(local.PasswordEnv, "fixture")
	t.Setenv(ad.PasswordEnv, "fixture")
	if reason := adPrerequisite(c, local, ad); reason != "" {
		t.Fatal(reason)
	}
	c.LogoutBeforeAuth = false
	if adPrerequisite(c, local, ad) == "" {
		t.Fatal("switch requires logout")
	}
	c.LogoutBeforeAuth = true
	ad.PortalURL = "https://other.example"
	if adPrerequisite(c, local, ad) == "" {
		t.Fatal("accepted unrelated portal")
	}
	ad.PortalURL = "https://asm.example"
	for _, key := range []string{ad.PasswordEnv, local.PasswordEnv} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, "")
			if adPrerequisite(c, local, ad) == "" {
				t.Fatal("accepted missing password", key)
			}
		})
	}
}

func TestADSessionIdentity(t *testing.T) {
	p := authProfile{SessionUsername: "user@example.org", Sources: []string{"AuthAdDomain"}}
	s := onlineSession{UserName: "user@example.org", AuthType: "AdDomain", AuthTime: "1234"}
	if !s.matches(p) {
		t.Fatal("AD session missed")
	}
	s.AuthType = "Localhost"
	if s.matches(p) {
		t.Fatal("accepted local session")
	}
	s.AuthType = "AdDomain"
	s.UserName = "user@other.example"
	if s.matches(p) {
		t.Fatal("accepted another domain")
	}
}
