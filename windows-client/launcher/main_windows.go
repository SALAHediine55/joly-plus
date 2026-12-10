//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var (
	shell32 = syscall.NewLazyDLL("shell32.dll")
	user32  = syscall.NewLazyDLL("user32.dll")
	isUserAnAdmin = shell32.NewProc("IsUserAnAdmin")
	shellExecuteW = shell32.NewProc("ShellExecuteW")
	messageBoxW = user32.NewProc("MessageBoxW")
)

func showMessage(title, message string) {
	t, _ := syscall.UTF16PtrFromString(title)
	m, _ := syscall.UTF16PtrFromString(message)
	messageBoxW.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), 0x10|0x0)
}

func appLogPath() string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		base, _ = os.UserConfigDir()
	}
	return filepath.Join(base, "JOLYPLUS", "logs", "launcher.log")
}

func main() {
	exe, err := os.Executable()
	if err != nil {
		showMessage("JOLY PLUS", "Cannot locate JOLYPLUS.exe:\n"+err.Error())
		return
	}
	base := filepath.Dir(exe)
	script := filepath.Join(base, "JOLYPLUS-GUI.ps1")
	if _, err := os.Stat(script); err != nil {
		showMessage("JOLY PLUS", "JOLYPLUS-GUI.ps1 was not found.\nExtract the complete ZIP into one folder and keep all files together.\n\nExpected: "+script)
		return
	}

	// Ask Windows for elevation using the native UAC ShellExecute "runas" verb.
	admin, _, _ := isUserAnAdmin.Call()
	if admin == 0 {
		e, _ := syscall.UTF16PtrFromString(exe)
		verb, _ := syscall.UTF16PtrFromString("runas")
		dir, _ := syscall.UTF16PtrFromString(base)
		ret, _, callErr := shellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(e)), 0, uintptr(unsafe.Pointer(dir)), 1)
		if ret <= 32 {
			if ret == 5 {
				showMessage("JOLY PLUS", "Windows refused the Administrator launch. Please approve the UAC prompt and try again.")
			} else {
				showMessage("JOLY PLUS", fmt.Sprintf("Could not restart JOLY PLUS with Administrator rights (code %d). %v", ret, callErr))
			}
		}
		return
	}

	powershell, err := exec.LookPath("powershell.exe")
	if err != nil {
		showMessage("JOLY PLUS", "Windows PowerShell was not found. JOLY PLUS cannot open its interface.")
		return
	}
	logPath := appLogPath()
	if err := os.MkdirAll(filepath.Dir(logPath), 0700); err != nil {
		showMessage("JOLY PLUS", "Cannot create the diagnostic log folder:\n"+err.Error())
		return
	}
	logFile, err := os.Create(logPath)
	if err != nil {
		showMessage("JOLY PLUS", "Cannot create launcher log:\n"+err.Error())
		return
	}
	defer logFile.Close()
	_, _ = logFile.WriteString("JOLY PLUS launcher started.\r\n")
	cmd := exec.Command(powershell, "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-STA", "-WindowStyle", "Hidden", "-File", script)
	cmd.Dir = base
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Run(); err != nil {
		_, _ = logFile.WriteString("\r\nPowerShell launch error: " + err.Error() + "\r\n")
		_ = logFile.Sync()
		data, _ := os.ReadFile(logPath)
		detail := strings.TrimSpace(string(data))
		if len(detail) > 1800 {
			detail = detail[len(detail)-1800:]
		}
		showMessage("JOLY PLUS - startup error", "The interface could not start. Diagnostic details were saved to:\n"+logPath+"\n\n"+detail)
	}
}
