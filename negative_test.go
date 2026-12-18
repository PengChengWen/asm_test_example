package main

import "testing"

func TestMismatchPasswordAlwaysDiffers(t *testing.T) {
	for _, password := range []string{"Passw0rd!", "x", "A123456789012345678901234567890123456789012345678901234567890", "长密码测试值"} {
		derived, err := mismatchPassword(password)
		if err != nil {
			t.Fatalf("%q: %v", password, err)
		}
		if derived == password || derived == "" {
			t.Fatalf("derived password equals the configured one for %q", password)
		}
		if len(derived) > 128 {
			t.Fatalf("derived password too long for %q", password)
		}
	}
	if _, err := mismatchPassword(""); err == nil {
		t.Fatal("empty password must be rejected")
	}
}

func TestRejectionMessage(t *testing.T) {
	for _, tc := range []struct{ text, want string }{
		{"用户名或密码错误，请重新输入", "密码错误"},
		{"认证成功", ""},
		{"", ""},
	} {
		if got := rejectionMessage(tc.text); got != tc.want {
			t.Fatalf("rejectionMessage(%q) = %q, want %q", tc.text, got, tc.want)
		}
	}
}
