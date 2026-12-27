package main

import (
	"encoding/base64"
	"regexp"
	"strings"
	"unicode/utf16"
)

// splitCmd zerlegt eine Befehlszeile, Anführungszeichen halten zusammen.
func splitCmd(s string) (out []string) {
	var b strings.Builder
	q, any := false, false
	for _, c := range s {
		switch {
		case c == '"':
			q, any = !q, true
		case (c == ' ' || c == '\t') && !q:
			if any {
				out = append(out, b.String())
				b.Reset()
				any = false
			}
		default:
			b.WriteRune(c)
			any = true
		}
	}
	if any {
		out = append(out, b.String())
	}
	return
}

var chromeTypes = map[string]string{"renderer": "Page or extension", "gpu-process": "Graphics", "crashpad-handler": "Crash reports", "ppapi": "Plug-in", "zygote": "Helper", "extensionhost": "Extensions", "tab": "Page"}

var runners = map[string]bool{"python.exe": true, "pythonw.exe": true, "py.exe": true, "node.exe": true, "deno.exe": true, "bun.exe": true, "ruby.exe": true, "perl.exe": true, "php.exe": true,
	"wscript.exe": true, "cscript.exe": true, "java.exe": true, "javaw.exe": true, "powershell.exe": true, "pwsh.exe": true, "cmd.exe": true, "rundll32.exe": true, "dotnet.exe": true}

// explain sagt in wenigen Worten, was genau dieser Prozess tut.
func explain(p *Proc, a *App) string {
	if len(p.Services) > 0 {
		return strings.Join(p.Services, ", ")
	}
	args := splitCmd(p.Cmd)
	if len(args) < 2 {
		return ""
	}
	exe := strings.ToLower(baseName(a.Path))
	for i, x := range args[1:] {
		if t, ok := strings.CutPrefix(x, "--type="); ok {
			if n := chromeTypes[strings.ToLower(t)]; n != "" {
				return n
			}
			if t == "utility" {
				if j := strings.Index(p.Cmd, "--utility-sub-type="); j >= 0 {
					n, _, _ := strings.Cut(p.Cmd[j+19:], " ")
					switch {
					case strings.HasPrefix(n, "network."):
						return "Network"
					case strings.HasPrefix(n, "audio."):
						return "Sound"
					case strings.HasPrefix(n, "storage."):
						return "Storage"
					}
				}
			}
			return "Helper"
		}
		if x == "-contentproc" && i < 2 { // Firefox nennt die Art zuletzt
			switch l := args[len(args)-1]; l {
			case "tab":
				return "Page or extension"
			case "gpu":
				return "Graphics"
			case "socket":
				return "Network"
			}
			return "Helper"
		}
	}
	if !runners[exe] {
		return ""
	}
	if strings.HasPrefix(exe, "powershell") || exe == "pwsh.exe" {
		if s, _ := psDecode(args); s != "" {
			return cut(strings.Join(strings.Fields(s), " "), 80)
		}
	}
	skip := false
	for i, x := range args[1:] {
		l := strings.ToLower(x)
		switch {
		case skip:
			skip = false
		case (l == "-m" || l == "-jar" || l == "-file" || l == "-f" || l == "/c" || l == "/k" || l == "-c" || l == "-command") && i+2 < len(args):
			if l == "-m" {
				return "Module " + args[i+2]
			}
			if l == "-jar" || l == "-file" || l == "-f" {
				return baseName(args[i+2])
			}
			return cut(strings.Join(args[i+2:], " "), 80)
		case l == "-executionpolicy" || l == "-ep" || l == "-windowstyle" || l == "-w" || l == "-version" || l == "-cp" || l == "-classpath" || l == "-r" || l == "--require":
			skip = true
		case strings.HasPrefix(x, "-") || strings.HasPrefix(x, "/") && exe != "node.exe":
		default:
			return cut(baseName(x), 80)
		}
	}
	return ""
}

func cut(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// psDecode macht einen verschlüsselt wirkenden PowerShell-Befehl lesbar.
func psDecode(args []string) (string, bool) {
	for i := 1; i+1 < len(args); i++ {
		l := strings.ToLower(strings.TrimLeft(args[i], "-/"))
		if (strings.HasPrefix(args[i], "-") || strings.HasPrefix(args[i], "/")) && (l == "e" || l == "ec" || len(l) >= 2 && strings.HasPrefix("encodedcommand", l)) {
			b, err := base64.StdEncoding.DecodeString(args[i+1])
			if err != nil {
				b, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(args[i+1], "="))
			}
			if err != nil || len(b) < 2 {
				return "", true
			}
			u := make([]uint16, len(b)/2)
			for k := range u {
				u[k] = le.Uint16(b[k*2:])
			}
			return string(utf16.Decode(u)), true
		}
	}
	return "", false
}

var secretArg = regexp.MustCompile(`(?i)((?:--?|/)?[\w.-]*(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|credential)[\w.-]*)(\s*[=:]\s*|\s+)("[^"]*"|'[^']*'|[^\s"']+)`)
var urlPass = regexp.MustCompile(`(://[^/\s:@]*:)[^/\s@]+@`)
var headerPass = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[\w.~+/=-]{8,}`)

// mask versteckt Kennwörter in Befehlszeilen, bevor sie auf die Platte kommen.
func mask(s string) string {
	s = headerPass.ReplaceAllString(s, "$1 •••")
	s = urlPass.ReplaceAllString(s, "${1}•••@")
	return secretArg.ReplaceAllString(s, "$1$2•••")
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
