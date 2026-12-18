package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAgentPackageOrigin(t *testing.T) {
	c := config{SSHAddress: "192.0.2.1:22", AdminURL: "https://192.0.2.1:8443", PortalURL: "http://192.0.2.1/access/ui/index.html"}
	prefix := "192.0.2.1_80_http_0"
	for special, want := range map[bool]string{false: prefix + "_IsSetup_Agent.exe", true: "clientzip/" + prefix + "_IsSetup_Agent.zip.exe"} {
		got, err := agentPackage(c, prefix, special)
		if err != nil || got != want {
			t.Fatalf("got %q, %v", got, err)
		}
	}
	for _, bad := range []string{"", "../" + prefix, "192.0.2.2_80_http_0", "192.0.2.1_443_https_0", prefix + "/file"} {
		if _, err := agentPackage(c, bad, false); err == nil {
			t.Fatalf("unexpected prefix %q", bad)
		}
	}
	c.SSHAddress = "192.0.2.2:22"
	if _, err := agentPackage(c, prefix, false); err == nil {
		t.Fatal("allowed another SSH host")
	}
}

func TestVerifyAgentWithoutExecution(t *testing.T) {
	f := filepath.Join(t.TempDir(), "fixture.exe")
	for _, tc := range []struct{ data, want string }{
		{"MZ fixture", "/S"},
		{"MZ Inno Setup Setup Data", "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART"},
	} {
		b := []byte(tc.data)
		if err := os.WriteFile(f, b, 0600); err != nil {
			t.Fatal(err)
		}
		sum := fmt.Sprintf("%x", sha256.Sum256(b))
		args, err := verifyAgent(f, sum, nil)
		if err != nil || strings.Join(args, " ") != tc.want {
			t.Fatal(args, err)
		}
		args, err = verifyAgent(f, sum, []string{"/custom"})
		if err != nil || strings.Join(args, " ") != "/custom" {
			t.Fatal(args, err)
		}
		if _, err := verifyAgent(f, strings.Repeat("0", 64), nil); err == nil {
			t.Fatal("wrong hash accepted")
		}
	}
}
