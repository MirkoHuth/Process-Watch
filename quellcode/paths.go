package main

import (
	"os"
	"strings"
)

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func dirName(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[:i]
	}
	return ""
}

func extOf(p string) string {
	b := strings.ToLower(baseName(p))
	if i := strings.LastIndexByte(b, '.'); i > 0 {
		return b[i:]
	}
	return ""
}

// under: liegt p in root oder ist es root selbst? Beide klein geschrieben.
func under(p, root string) bool {
	root = strings.TrimRight(root, `\`)
	return root != "" && (p == root || strings.HasPrefix(p, root+`\`))
}

func winDir() string {
	w := os.Getenv("SystemRoot")
	if w == "" {
		w = `C:\Windows`
	}
	return strings.ToLower(w)
}

func inWindows(p string) bool { return strings.HasPrefix(strings.ToLower(p), winDir()+`\`) }

// Windows-Prozesse, die nur aus dem Windows-Ordner laufen dürfen.
var systemNames = map[string]bool{
	"svchost.exe": true, "lsass.exe": true, "csrss.exe": true, "services.exe": true, "winlogon.exe": true, "wininit.exe": true, "smss.exe": true,
	"explorer.exe": true, "spoolsv.exe": true, "taskhostw.exe": true, "runtimebroker.exe": true, "dwm.exe": true, "conhost.exe": true, "sihost.exe": true,
	"fontdrvhost.exe": true, "lsaiso.exe": true, "ctfmon.exe": true, "audiodg.exe": true,
}

// Bordmittel, die im Auftrag anderer arbeiten.
var scriptHosts = map[string]string{
	"powershell.exe": "PowerShell", "pwsh.exe": "PowerShell", "wscript.exe": "Windows Script Host", "cscript.exe": "Windows Script Host", "mshta.exe": "HTML application host",
	"rundll32.exe": "Rundll32", "regsvr32.exe": "Regsvr32", "certutil.exe": "Certutil", "bitsadmin.exe": "Bitsadmin", "cmd.exe": "Command Prompt", "wmic.exe": "WMIC", "msbuild.exe": "MSBuild",
	"installutil.exe": "InstallUtil",
}

// winOwn: gehört zu Windows und arbeitet nicht im Auftrag eines Skripts.
func winOwn(path string) bool {
	l := strings.ToLower(path)
	if inWindows(path) {
		return scriptHosts[baseName(l)] == "" && !strings.Contains(l, `\temp\`) && !strings.Contains(l, `\tasks\`)
	}
	return strings.Contains(l, `:\programdata\microsoft\windows defender\`) || strings.Contains(l, `:\program files\windows defender\`)
}

// protected: wird nie angehalten oder automatisch beendet.
func protected(path string) bool { return path == "" || winOwn(path) }

func tempPath(p string) bool {
	p = strings.ToLower(p)
	for _, s := range []string{`\temp\`, `\tmp\`, `\downloads\`, `\$recycle.bin\`, `\users\public\`} {
		if strings.Contains(p, s) {
			return true
		}
	}
	return false
}

// dosPath übersetzt Kernel-Pfade in das, was im Explorer steht.
func dosPath(p string, drives map[string]string) string {
	for dev, d := range drives {
		if len(p) > len(dev) && strings.EqualFold(p[:len(dev)], dev) && p[len(dev)] == '\\' {
			return d + p[len(dev):]
		}
	}
	if r, ok := strings.CutPrefix(p, `\Device\Mup\`); ok {
		return `\\` + r
	}
	if r, ok := strings.CutPrefix(p, `\SystemRoot\`); ok {
		return strings.ToUpper(winDir()[:1]) + `:\Windows\` + r
	}
	return strings.TrimPrefix(p, `\??\`)
}

func cleanPath(p string) string {
	p = strings.ReplaceAll(strings.Trim(strings.TrimSpace(p), `"`), "/", `\`)
	if len(p) > 3 {
		p = strings.TrimRight(p, `\`)
	}
	return p
}

func fullPath(p string) bool {
	return len(p) >= 3 && p[1] == ':' && p[2] == '\\' || strings.HasPrefix(p, `\\`)
}
