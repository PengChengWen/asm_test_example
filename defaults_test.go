package main

import (
	"os"
	"testing"
)

func TestApplyDefaultsFillsEmptyFields(t *testing.T) {
	c := applyDefaults(config{})
	if c.AdminURL != defaultAdminURL || c.SSHAddress != defaultSSHAddress || c.SSHUser != defaultSSHUser {
		t.Fatalf("连接默认值未补齐：%+v", c)
	}
	if c.TargetPort != defaultTargetPort || c.PollSeconds != defaultPollSeconds || c.TimeoutSeconds != defaultTimeoutSeconds {
		t.Fatalf("端口或时限默认值未补齐：%+v", c)
	}
	if c.LogDirectory != defaultLogDirectory || c.NACLogName != defaultNACLogName || c.VersionFile != defaultVersionFile {
		t.Fatalf("服务端路径默认值未补齐：%+v", c)
	}
	if c.AdminTokenEnv == "" || c.SSHPasswordEnv == "" || c.ClientTokenEnv == "" {
		t.Fatalf("环境变量名默认值未补齐：%+v", c)
	}
	if c.ExpectedVersion != defaultExpectedVersion {
		t.Fatalf("版本默认值 = %q", c.ExpectedVersion)
	}
	hostname, err := os.Hostname()
	if err != nil || c.TerminalName != hostname {
		t.Fatalf("终端名默认值 = %q（主机名 %q）", c.TerminalName, hostname)
	}
	if c.AuthProfiles["AUTH-01"].OptionLabel != "用户名密码" || c.AuthProfiles["AUTH-16"].OptionLabel != "飞书认证" {
		t.Fatalf("认证方式默认值未补齐：%+v", c.AuthProfiles)
	}
	if c.AuthProfiles["AUTH-03"].PasswordEnv != defaultADPassword {
		t.Fatalf("AD 密码变量默认值 = %q", c.AuthProfiles["AUTH-03"].PasswordEnv)
	}
}

func TestApplyDefaultsKeepsExplicitValues(t *testing.T) {
	c := applyDefaults(config{
		AdminURL: "https://10.0.0.9:8443", SSHAddress: "10.0.0.9:2200", SSHUser: "asmtest",
		TargetPort: 3389, PollSeconds: 30, TimeoutSeconds: 120, TerminalName: "WIN11-T1",
		SourceIP: "10.0.0.20", AuthProfiles: map[string]authProfile{
			"AUTH-01": {Username: "asmtest-r1", OptionLabel: "本地账号"},
		},
	})
	if c.AdminURL != "https://10.0.0.9:8443" || c.SSHAddress != "10.0.0.9:2200" || c.SSHUser != "asmtest" {
		t.Fatalf("已填写内容被覆盖：%+v", c)
	}
	if c.TargetPort != 3389 || c.PollSeconds != 30 || c.TimeoutSeconds != 120 {
		t.Fatalf("已填写数值被覆盖：%+v", c)
	}
	if c.TerminalName != "WIN11-T1" || c.SourceIP != "10.0.0.20" {
		t.Fatalf("本机信息被覆盖：%+v", c)
	}
	if c.AuthProfiles["AUTH-01"].OptionLabel != "本地账号" {
		t.Fatal("已填写的认证方式被覆盖")
	}
	if c.AuthProfiles["AUTH-01"].PasswordEnv != defaultLocalPassword {
		t.Fatal("密码变量名未补齐")
	}
}

func TestApplyDefaultsSyncsPositiveAndNegativeAccounts(t *testing.T) {
	c := applyDefaults(config{AuthProfiles: map[string]authProfile{
		"AUTH-03": {Username: `CORP\tester`, LoginUsername: "tester@corp.example"},
	}})
	if c.AuthProfiles["AUTH-04"].Username != `CORP\tester` || c.AuthProfiles["AUTH-04"].LoginUsername != "tester@corp.example" {
		t.Fatalf("AD 负向账号未同步：%+v", c.AuthProfiles["AUTH-04"])
	}
	if c.AuthProfiles["AUTH-03"].OptionLabel != "AD域" {
		t.Fatalf("AD 认证方式默认值缺失：%+v", c.AuthProfiles["AUTH-03"])
	}
}

func TestViewExposesDefaults(t *testing.T) {
	view := viewOf(config{})
	if view.SSHHost != "172.20.29.126" || view.SSHPort != 22 || view.SSHUser != "root" {
		t.Fatalf("界面未显示连接默认值：%+v", view)
	}
	if view.TargetPort != 445 || view.PollSeconds != 5 || view.TimeoutSeconds != 900 {
		t.Fatalf("界面未显示端口与时限默认值：%+v", view)
	}
	if view.NACLogName == "" || view.BrokerLogName == "" || view.LocalOption == "" {
		t.Fatalf("界面未显示服务端与认证默认值：%+v", view)
	}
}
