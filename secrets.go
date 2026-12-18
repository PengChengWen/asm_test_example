package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// secrets 保存界面录入的凭据，值为加密后的字符串，不落明文。
// 文件与 config.local.json 同目录，权限 0600，且已被 .gitignore 忽略。
type secrets map[string]string

const secretPrefix = "secret:"

func secretsPath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "secrets.json")
}

func loadSecrets(configPath string) secrets {
	s := secrets{}
	data, err := os.ReadFile(secretsPath(configPath))
	if err == nil && json.Unmarshal(data, &s) == nil {
		return s
	}
	return secrets{}
}

func (s secrets) save(configPath string) error {
	path := secretsPath(configPath)
	if len(s) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		return err
	}
	return os.Chmod(path, 0600)
}

// apply 把已保存的凭据注入进程环境，供既有的 *Env 读取路径使用。
func (s secrets) apply() error {
	for name, sealed := range s {
		plain, err := openSecret(sealed)
		if err != nil {
			return errors.New(name + " 解密失败：" + err.Error())
		}
		if err := os.Setenv(name, plain); err != nil {
			return err
		}
	}
	return nil
}

func (s secrets) names() map[string]bool {
	saved := map[string]bool{}
	for name, sealed := range s {
		saved[name] = strings.TrimSpace(sealed) != ""
	}
	return saved
}

func (s secrets) put(name, value string) error {
	if strings.TrimSpace(value) == "" {
		delete(s, name)
		return nil
	}
	sealed, err := sealSecret(value)
	if err != nil {
		return err
	}
	s[name] = sealed
	return nil
}
