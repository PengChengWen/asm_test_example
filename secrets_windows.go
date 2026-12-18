//go:build windows

package main

import (
	"encoding/base64"
	"errors"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// sealSecret 用当前 Windows 用户的 DPAPI 密钥加密，只有同一用户在同一台机器上能解开。
func sealSecret(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	input := []byte(plain)
	in := windows.DataBlob{Size: uint32(len(input)), Data: &input[0]}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, nil, 0, nil, 0, &out); err != nil {
		return "", err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return "dpapi:" + base64.StdEncoding.EncodeToString(unsafe.Slice(out.Data, out.Size)), nil
}

func openSecret(stored string) (string, error) {
	payload, ok := strings.CutPrefix(stored, "dpapi:")
	if !ok {
		return "", errors.New("凭据不是本机 DPAPI 格式，请重新录入")
	}
	blob, err := base64.StdEncoding.DecodeString(payload)
	if err != nil || len(blob) == 0 {
		return "", errors.New("凭据内容损坏")
	}
	in := windows.DataBlob{Size: uint32(len(blob)), Data: &blob[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, 0, &out); err != nil {
		return "", err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return string(unsafe.Slice(out.Data, out.Size)), nil
}
