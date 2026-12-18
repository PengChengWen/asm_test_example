package main

import (
	"runtime"
	"testing"
)

func TestNewerVersion(t *testing.T) {
	for _, tc := range []struct {
		candidate, current string
		want               bool
	}{
		{"159.0.4402.55", "158.0.4370.61", true},
		{"158.0.4370.61", "159.0.4402.55", false},
		{"120.0.1", "120.0.1", false},
		{"120.0.2", "120.0.1", true},
	} {
		if got := newerVersion(tc.candidate, tc.current); got != tc.want {
			t.Errorf("newerVersion(%s, %s) = %v, want %v", tc.candidate, tc.current, got, tc.want)
		}
	}
}

func TestEdgeVersionDetected(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("仅在 Windows 检查 Edge 安装目录")
	}
	version, err := edgeVersion()
	if err != nil {
		t.Skipf("本机未安装 Edge: %v", err)
	}
	if majorVersion(version) == "" {
		t.Fatalf("invalid Edge version %q", version)
	}
	t.Logf("本机 Edge 版本 %s", version)
}
