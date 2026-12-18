package main

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// installDriver 按本机 Edge 版本下载匹配的 msedgedriver，供浏览器自动化使用。
func installDriver(ctx context.Context, c config, result *report) {
	edge, err := edgeVersion()
	if err != nil {
		result.add("DRV-01", "Edge 驱动安装", "BLOCKED", "未读取到本机 Edge 版本。"+err.Error())
		return
	}
	target := strings.TrimSpace(c.EdgeDriverPath)
	if target == "" || target == "msedgedriver.exe" {
		target = filepath.Join("tools", "msedgedriver.exe")
	}
	if info, err := os.Stat(target); err == nil && !info.IsDir() {
		if installed, err := driverVersion(target); err == nil && majorVersion(installed) == majorVersion(edge) {
			result.add("DRV-01", "Edge 驱动安装", "PASS", fmt.Sprintf("已存在匹配驱动 %s（%s）", target, installed))
			return
		}
	}
	link := fmt.Sprintf("https://msedgedriver.microsoft.com/%s/edgedriver_win64.zip", edge)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		result.add("DRV-01", "Edge 驱动安装", "BLOCKED", err.Error())
		return
	}
	client := http.Client{Timeout: 3 * time.Minute}
	response, err := client.Do(request)
	if err != nil {
		result.add("DRV-01", "Edge 驱动安装", "BLOCKED", "驱动下载失败。"+err.Error())
		return
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		result.add("DRV-01", "Edge 驱动安装", "BLOCKED", fmt.Sprintf("驱动下载返回 HTTP %d，请确认 Edge %s 有对应驱动", response.StatusCode, edge))
		return
	}
	archive, err := os.CreateTemp("", "edgedriver-*.zip")
	if err != nil {
		result.add("DRV-01", "Edge 驱动安装", "BLOCKED", err.Error())
		return
	}
	defer os.Remove(archive.Name())
	if _, err := io.Copy(archive, response.Body); err != nil {
		archive.Close()
		result.add("DRV-01", "Edge 驱动安装", "BLOCKED", "驱动包写入失败。"+err.Error())
		return
	}
	archive.Close()
	if err := extractDriver(archive.Name(), target); err != nil {
		result.add("DRV-01", "Edge 驱动安装", "BLOCKED", "驱动解压失败。"+err.Error())
		return
	}
	version, err := driverVersion(target)
	if err != nil {
		result.add("DRV-01", "Edge 驱动安装", "BLOCKED", "驱动已下载但无法执行。"+err.Error())
		return
	}
	if majorVersion(version) != majorVersion(edge) {
		result.add("DRV-01", "Edge 驱动安装", "FAIL", fmt.Sprintf("已下载驱动版本 %s，与 Edge %s 主版本不一致", version, edge))
		return
	}
	result.add("DRV-01", "Edge 驱动安装", "PASS", fmt.Sprintf("已安装 %s，Edge %s", target, version))
}

// extractDriver 只取出压缩包中的 msedgedriver.exe，忽略说明文件。
func extractDriver(archivePath, target string) error {
	reader, err := zip.OpenReader(archivePath)
	if err != nil {
		return err
	}
	defer reader.Close()
	for _, entry := range reader.File {
		if !strings.EqualFold(filepath.Base(entry.Name), "msedgedriver.exe") {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		source, err := entry.Open()
		if err != nil {
			return err
		}
		defer source.Close()
		destination, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0700)
		if err != nil {
			return err
		}
		if _, err := io.Copy(destination, source); err != nil {
			destination.Close()
			return err
		}
		return destination.Close()
	}
	return errors.New("驱动包中未找到 msedgedriver.exe")
}
