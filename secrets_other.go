//go:build !windows

package main

import (
	"encoding/base64"
	"errors"
	"strings"
)

// 非 Windows 环境没有 DPAPI，仅做编码存储；正式使用请在 Windows 终端运行。
func sealSecret(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	return "plain:" + base64.StdEncoding.EncodeToString([]byte(plain)), nil
}

func openSecret(stored string) (string, error) {
	payload, ok := strings.CutPrefix(stored, "plain:")
	if !ok {
		return "", errors.New("凭据不是本机可识别的格式，请重新录入")
	}
	plain, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}
