//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func main() {
	exe, err := os.Executable()
	if err != nil { return }
	// Require elevation for Wintun adapter and full-tunnel route management.
	if exec.Command("net", "session").Run() != nil {
		cmd := exec.Command("powershell.exe", "-NoProfile", "-WindowStyle", "Hidden", "-Command",
			"Start-Process -FilePath "+psQuote(exe)+" -Verb RunAs")
		_ = cmd.Start()
		return
	}
	script := filepath.Join(filepath.Dir(exe), "JOLYPLUS-GUI.ps1")
	cmd := exec.Command("powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-STA", "-WindowStyle", "Hidden", "-File", script)
	cmd.Dir = filepath.Dir(exe)
	_ = cmd.Run()
}
