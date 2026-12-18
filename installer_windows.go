package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Layout of SHELLEXECUTEINFOW. Keep hProcess so installation stays synchronous.
type shellExecuteInfo struct {
	size, mask                        uint32
	window                            uintptr
	verb, file, parameters, directory *uint16
	show                              int32
	instance, idList, class, classKey uintptr
	hotKey                            uint32
	icon                              uintptr
	process                           windows.Handle
}

func retryElevated(ctx context.Context, cmd *exec.Cmd, startErr error) (uint32, error) {
	if !errors.Is(startErr, windows.ERROR_ELEVATION_REQUIRED) {
		return 0, startErr
	}
	var args []string
	for _, arg := range cmd.Args[1:] {
		args = append(args, windows.EscapeArg(arg))
	}
	const (
		seeMaskNoCloseProcess = 0x40
		seeMaskNoAsync        = 0x100
		seeMaskFlagNoUI       = 0x400
	)
	info := shellExecuteInfo{mask: seeMaskNoCloseProcess | seeMaskNoAsync | seeMaskFlagNoUI, show: 1}
	info.size = uint32(unsafe.Sizeof(info))
	for field, value := range map[**uint16]string{
		&info.verb: "runas", &info.file: cmd.Path, &info.directory: cmd.Dir, &info.parameters: strings.Join(args, " "),
	} {
		p, err := windows.UTF16PtrFromString(value)
		if err != nil {
			return 0, err
		}
		*field = p
	}
	fmt.Fprintln(console, "CLI-02 安装程序需要管理员权限，请在 Windows UAC 窗口确认安装小助手")
	if err := launchElevated(&info); err != nil {
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return 0, errors.New("已取消 Windows UAC 授权，未启动安装")
		}
		return 0, fmt.Errorf("无法启动管理员安装，请核对 Windows 权限：%w", err)
	}
	if info.process == 0 {
		return 0, errors.New("未获得安装进程句柄，请核对客户端状态")
	}
	defer windows.CloseHandle(info.process)
	for ctx.Err() == nil {
		state, err := windows.WaitForSingleObject(info.process, 250)
		if err != nil {
			return 0, err
		}
		switch state {
		case windows.WAIT_OBJECT_0:
			var code uint32
			err = windows.GetExitCodeProcess(info.process, &code)
			return code, err
		case uint32(windows.WAIT_TIMEOUT):
			continue
		default:
			return 0, fmt.Errorf("等待安装进程时收到异常状态 %d", state)
		}
	}
	return 0, ctx.Err()
}

func launchElevated(info *shellExecuteInfo) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); err == nil || errors.Is(err, windows.Errno(1)) {
		defer windows.CoUninitialize()
	}
	proc := windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")
	ok, _, err := proc.Call(uintptr(unsafe.Pointer(info)))
	runtime.KeepAlive(info)
	if ok == 0 {
		return err
	}
	return nil
}

// An ASM switch can leave the new server without an agent record. Check
// local evidence independently before launching a second installer.
func installedAgent() (string, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(snap)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	for err = windows.Process32First(snap, &entry); err == nil; err = windows.Process32Next(snap, &entry) {
		name := windows.UTF16ToString(entry.ExeFile[:])
		if strings.EqualFold(name, "IsaHelp.exe") {
			return name, nil
		}
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return "", err
	}
	for _, root := range []registry.Key{registry.LOCAL_MACHINE, registry.CURRENT_USER} {
		for _, view := range []uint32{registry.WOW64_32KEY, registry.WOW64_64KEY} {
			k, err := registry.OpenKey(root, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, registry.READ|view)
			if errors.Is(err, registry.ErrNotExist) {
				continue
			}
			if err != nil {
				return "", err
			}
			name, err := registeredAgent(k, view)
			k.Close()
			if name != "" || err != nil {
				return name, err
			}
		}
	}
	return "", nil
}

func registeredAgent(k registry.Key, view uint32) (string, error) {
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return "", err
	}
	for _, name := range names {
		sub, err := registry.OpenKey(k, name, registry.QUERY_VALUE|view)
		if err != nil {
			continue
		}
		display, _, _ := sub.GetStringValue("DisplayName")
		location, _, _ := sub.GetStringValue("InstallLocation")
		icon, _, _ := sub.GetStringValue("DisplayIcon")
		sub.Close()
		if strings.Contains(display, "入网小助手") || strings.Contains(display, "盈高小助手") || strings.Contains(strings.ToLower(display+" "+icon+" "+name), "isahelp") {
			return "Windows 已注册小助手", nil
		}
		if filepath.IsAbs(location) && len(filepath.VolumeName(location)) == 2 {
			if info, e := os.Stat(filepath.Join(location, "IsaHelp.exe")); e == nil && !info.IsDir() {
				return "IsaHelp.exe", nil
			}
		}
	}
	return "", nil
}
