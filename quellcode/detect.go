package main

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// In der ersten halben Stunde lernt Process Watch, was auf diesem PC normal ist.
const learnSeconds = 30 * 60

type detector struct {
	pend map[string][]func() []reaction
}

func (d *detector) init() { d.pend = map[string][]func() []reaction{} }

func (e *Engine) alert(a Alert) {
	now := time.Now().Unix()
	if m := e.st.Apps[a.Key]; m != nil && m.Trusted && a.Sev < 3 && a.Kind != "rule" {
		return
	}
	span := int64(24 * 3600)
	if a.Kind == "rule" {
		span = 600
	}
	for _, o := range e.st.Alerts {
		if o.Dedup == a.Dedup && now-o.Time < span {
			o.Count++
			if now-o.Last > 5 {
				e.alertRev++
			}
			o.Last = now
			return
		}
	}
	e.st.NextID++
	a.ID, a.Time, a.Last, a.Count = e.st.NextID, now, now, 1
	n := a
	e.st.Alerts = append([]*Alert{&n}, e.st.Alerts...)
	if len(e.st.Alerts) > 500 {
		e.st.Alerts = e.st.Alerts[:500]
	}
	e.alertRev++
	mode := e.st.Settings.Notify
	if e.OnAlert != nil && (mode == "alles" || mode == "wichtig" && a.Sev >= 2) {
		c := n
		go e.OnAlert(&c)
	}
}

// later führt f aus, sobald die Signatur des Programms geprüft ist.
func (d *detector) later(a *App, f func() []reaction) []reaction {
	if a.fileDone {
		return f()
	}
	if len(d.pend[a.Key]) < 200 {
		d.pend[a.Key] = append(d.pend[a.Key], f)
	}
	return nil
}

func (d *detector) fileKnown(a *App) (out []reaction) {
	l := d.pend[a.Key]
	delete(d.pend, a.Key)
	for _, f := range l {
		out = append(out, f()...)
	}
	return
}

func unsigned(a *App) bool { return a.File.Signed == 2 || a.File.Signed == 3 }

func sigText(a *App) string {
	switch {
	case unsigned(a):
		return "The program has no valid signature, so its origin cannot be verified."
	case a.File.Signed == 0:
		return "The signature could not be checked."
	case a.File.Company != "":
		return "Valid signature, publisher as stated: " + strings.TrimSuffix(a.File.Company, ".") + "."
	}
	return "Valid signature."
}

// started bewertet einen Prozess, der gerade begonnen hat.
func (d *detector) started(e *Engine, a *App, p *Proc, fresh bool, now time.Time) (req []reaction) {
	if p.Own {
		return
	}
	d.command(e, a, p, now)
	if a.Path == "" {
		return
	}
	exe := strings.ToLower(baseName(a.Path))
	who := ""
	if b := e.apps[p.Starter]; b != nil {
		who = b.Name
	}
	al := func(sev int, kind, dedup, title, text, advice string) {
		e.alert(Alert{Sev: sev, Kind: kind, App: a.Name, Key: a.Key, File: a.Path, UID: p.UID, Cmd: cut(mask(p.Cmd), 600), Dedup: dedup, Title: title, Text: text, Advice: advice})
	}
	if !inWindows(a.Path) {
		if systemNames[exe] {
			al(3, "masquerade", "masq|"+a.Key, exe+" is running from the wrong place",
				"A program named like a part of Windows is stored at "+a.Path+". The original is always in the Windows folder. Malware disguises itself this way.",
				"Pause the program now and run a full scan with Windows Security.")
		} else if n := lookalike(exe); n != "" {
			al(2, "masquerade", "look|"+a.Key, exe+" looks almost like "+n,
				"The name differs by one character from a part of Windows. Malware uses such names to go unnoticed. File: "+a.Path+".",
				"If you do not know the program, pause it and check the file with Windows Security.")
		}
	}
	b := strings.TrimSuffix(exe, extOf(exe))
	switch extOf(b) {
	case ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".txt", ".zip", ".mp4":
		al(3, "disguise", "disguise|"+a.Key, baseName(a.Path)+" only pretends to be a document",
			"The file is really a program and is running now. Windows hides the last ending by default, so it looks like "+b+".",
			"Pause or end the program and run a full scan with Windows Security.")
	}
	learn := e.learning(now) > 0
	return d.later(a, func() []reaction {
		held := e.guard(a, p, now)
		if a.File.Signed == 3 {
			al(3, "signature", "sig|"+a.Key, a.Name+" has an invalid signature",
				"The file "+a.Path+" was changed after it was signed, or its certificate is not trusted.",
				"Download the program again from its publisher and do not run this file until then.")
		}
		if len(held) > 0 {
			return held
		}
		if fresh && unsigned(a) && tempPath(a.Path) {
			al(2, "temp", "temp|"+a.Key, "Unknown program started from a temporary folder",
				a.Path+" is unsigned"+startedBy(who)+".", "It is often an installer or a portable tool. If you did not start it, pause it.")
		} else if fresh && !learn && e.st.Settings.AlertNewApp && !winOwn(a.Path) {
			sev := 0
			if unsigned(a) {
				sev = 1
			}
			al(sev, "new", "new|"+a.Key, a.Name+" is running for the first time", a.Path+startedBy(who)+". "+sigText(a), "If you know the program, there is nothing to do.")
		}
		return nil
	})
}

// lookalike findet Namen, die sich nur in einem Zeichen von einem Windows-Programm unterscheiden.
func lookalike(exe string) string {
	if len(exe) < 10 {
		return ""
	}
	l := make([]string, 0, len(systemNames))
	for n := range systemNames {
		l = append(l, n)
	}
	sort.Strings(l)
	for _, n := range l {
		if len(n) >= 10 && oneOff(exe, n) {
			return n
		}
	}
	return ""
}

func oneOff(a, b string) bool {
	if a == b {
		return false
	}
	if len(a) > len(b) {
		a, b = b, a
	}
	if len(b)-len(a) > 1 {
		return false
	}
	i := 0
	for i < len(a) && a[i] == b[i] {
		i++
	}
	if len(a) == len(b) {
		return a[i+1:] == b[i+1:] || i+1 < len(a) && a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:]
	}
	return a[i:] == b[i+1:]
}

// ---- Verdächtige Befehle ----

type cmdRule struct {
	re     *regexp.Regexp
	sev    int
	title  string
	text   string
	advice string
}

const badAdvice = "If you did not start this yourself, disconnect the PC from the network and run a full scan with Windows Security."

var cmdRules = []cmdRule{
	{regexp.MustCompile(`vssadmin(\.exe)?"?\s+(delete|resize)\s+shadow|wmic(\.exe)?"?\s+shadowcopy\s+delete|win32_shadowcopy.*(delete|remove-)|wbadmin(\.exe)?"?\s+delete\s+(catalog|backup|systemstatebackup)|bcdedit(\.exe)?"?.*recoveryenabled\s+no`), 3,
		"deletes your restore points", "This command removes the copies that Windows could use to restore your files. Ransomware does this right before it encrypts.", badAdvice},
	{regexp.MustCompile(`comsvcs(\.dll)?"?,?\s*(#\+?24|minidump)|procdump.*\blsass|reg(\.exe)?"?\s+save\s+"?hk(lm|ey_local_machine)\\(sam|security|system)\b`), 3,
		"tries to read Windows passwords", "This command copies the area where Windows keeps the passwords of signed-in users.", badAdvice},
	{regexp.MustCompile(`set-mppreference.*-disable\w+\s+(\$?true|1)|add-mppreference.*-exclusion|sc(\.exe)?"?\s+(stop|delete|config)\s+(windefend|wscsvc)|netsh(\.exe)?"?\s+(advfirewall\s+set\s+\w+\s+state|firewall\s+set\s+opmode).*(off|disable)`), 2,
		"weakens your protection", "This command turns off parts of Windows Defender or the firewall, or makes exceptions for certain files.", "Some installers and development tools do this. If you did not expect it, check your settings in Windows Security."},
	{regexp.MustCompile(`mshta(\.exe)?"?\s+"?(https?:|javascript:|vbscript:)|regsvr32(\.exe)?"?.*(/i:"?https?:|scrobj)|rundll32(\.exe)?"?\s+"?javascript:|certutil(\.exe)?"?.*-(urlcache|decode)\b|bitsadmin(\.exe)?"?.*/transfer`), 2,
		"uses a built-in tool to load code", "Attackers like this trick because the tool itself belongs to Windows and looks harmless.", badAdvice},
	{regexp.MustCompile(`schtasks(\.exe)?"?.*/create|new-scheduledtask|register-scheduledtask|reg(\.exe)?"?\s+add\s+.*\\currentversion\\run(once)?\b|sc(\.exe)?"?\s+create\s`), 1,
		"sets up something that starts on its own", "The command creates a scheduled task, a service or an autostart entry. Installers use this for updates, malware to survive a restart.", "The Protection section lists everything that starts with Windows."},
}

var psSigns = []*regexp.Regexp{
	regexp.MustCompile(`-w(i|in|indowstyle)?\s+(hidden|1)\b`),
	regexp.MustCompile(`downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|start-bitstransfer|net\.webclient|net\.sockets`),
	regexp.MustCompile(`\biex\b|invoke-expression|reflection\.assembly|frombase64string|virtualalloc`),
}

// Programme, die normalerweise keine Befehlszeile öffnen.
var docApps = map[string]string{"winword.exe": "Word", "excel.exe": "Excel", "powerpnt.exe": "PowerPoint", "outlook.exe": "Outlook", "onenote.exe": "OneNote", "acrobat.exe": "Acrobat", "acrord32.exe": "Acrobat Reader",
	"foxitpdfreader.exe": "Foxit PDF Reader", "sumatrapdf.exe": "SumatraPDF"}

func (d *detector) command(e *Engine, a *App, p *Proc, now time.Time) {
	if p.Own || p.cmdDone || !e.st.Settings.Commands {
		return
	}
	exe := strings.ToLower(baseName(a.Path))
	host := scriptHosts[exe]
	if par := e.procs[p.Parent]; par != nil && host != "" && p.Cmd != "" {
		b := e.apps[par.App]
		if b != nil && docApps[strings.ToLower(baseName(b.Path))] != "" {
			e.alert(Alert{Sev: 3, Kind: "macro", App: b.Name, Key: a.Key, File: a.Path, UID: p.UID, Cmd: cut(mask(p.Cmd), 600), Dedup: "macro|" + b.Key + a.Key,
				Title: docApps[strings.ToLower(baseName(b.Path))] + " opened " + host, Text: "A document viewer almost never needs this. Malicious documents install malware this way.",
				Advice: "Close the document and do not open it again. " + badAdvice})
		}
	}
	if p.Cmd == "" {
		return
	}
	p.cmdDone = true
	low := strings.ToLower(p.Cmd)
	extra := ""
	args := splitCmd(p.Cmd)
	ps := strings.HasPrefix(exe, "powershell") || exe == "pwsh.exe"
	enc := false
	if ps {
		var s string
		if s, enc = psDecode(args); s != "" {
			low += "\n" + strings.ToLower(s)
			extra = " In plain text: " + cut(strings.Join(strings.Fields(mask(s)), " "), 300)
		}
	}
	al := func(sev int, kind, title, text, advice string) {
		who := ""
		if b := e.apps[p.Starter]; b != nil {
			who = " Started by " + b.Name + "."
		}
		e.alert(Alert{Sev: sev, Kind: kind, App: a.Name, Key: a.Key, File: a.Path, UID: p.UID, Cmd: cut(mask(p.Cmd), 600), Dedup: kind + "|" + title + "|" + p.Starter, Title: title, Text: text + who + extra, Advice: advice})
	}
	// Nur Programme, die den Befehl selbst ausführen. Ein Editor, der eine
	// Datei mit so einem Namen öffnet, ist nicht gemeint.
	tool := host != "" || inWindows(a.Path) || strings.HasPrefix(exe, "procdump") || !strings.Contains(exe, ".")
	if tool {
		for _, r := range cmdRules {
			if r.re.MatchString(low) {
				al(r.sev, "command", a.Name+" "+r.title, r.text, r.advice)
				return
			}
		}
	}
	if ps {
		n := 0
		for _, r := range psSigns {
			if r.MatchString(low) {
				n++
			}
		}
		if enc {
			n++
		}
		if n >= 2 {
			al(2, "command", "PowerShell is running a hidden or disguised command", "It downloads code, hides its window or conceals what it does.", "Development tools and installers sometimes do this too. "+badAdvice)
		}
	}
}

// ---- Abstürze, Dauerlast, Speicher ----

func (d *detector) crash(e *Engine, a *App, p *Proc, why string) {
	if !e.st.Settings.Crashes || p.Own {
		return
	}
	n := ""
	if a.Crashes > 1 {
		n = fmt.Sprintf(" It has crashed %d times since Process Watch started.", a.Crashes)
	}
	e.alert(Alert{Sev: 1, Kind: "crash", App: a.Name, Key: a.Key, File: a.Path, UID: p.UID, Dedup: "crash|" + a.Key,
		Title: a.Name + " has crashed", Text: why + " (code " + exitCode(p.Exit) + ")." + n,
		Advice: "If it happens again, update or reinstall the program. Several programs crashing points to faulty memory or a driver."})
}

func (d *detector) tick(e *Engine, mem float64, now time.Time) (req []reaction) {
	s := e.st.Settings
	for _, a := range e.apps {
		if a.N == 0 {
			a.hot = 0
			continue
		}
		if a.CPU >= float64(max(5, s.CPUPct)) {
			a.hot++
		} else if a.hot > 0 {
			a.hot -= min(a.hot, 5) // kurze Pausen verzeihen
		}
		if a.hot == max(1, s.CPUMin)*60 && !winOwn(a.Path) {
			e.alert(Alert{Sev: 1, Kind: "cpu", App: a.Name, Key: a.Key, File: a.Path, Dedup: "cpu|" + a.Key,
				Title: a.Name + " has kept the processor busy for a long time", Text: fmt.Sprintf("Above %d %% for %d minutes, now %.0f %%.", s.CPUPct, s.CPUMin, a.CPU),
				Advice: "Normal for games, video export, compiling and AI models. Otherwise it may have hung, or it is mining cryptocurrency."})
		}
		if s.Leaks && now.Unix()%30 == 0 && leaking(a.mem10) {
			e.alert(Alert{Sev: 1, Kind: "leak", App: a.Name, Key: a.Key, File: a.Path, Dedup: "leak|" + a.Key,
				Title: a.Name + " needs more and more memory", Text: fmt.Sprintf("From %.1f to %.1f GB within %d minutes, without a break.", float64(a.mem10[0])/1e9, float64(a.Mem)/1e9, len(a.mem10)/2),
				Advice: "If you are not working with large files, save your work and restart the program."})
		}
	}
	if mem >= float64(max(50, s.MemPct)) {
		e.memHigh++
	} else {
		e.memHigh = 0
	}
	if e.memHigh == 60 {
		l := make([]*App, 0, len(e.apps))
		for _, a := range e.apps {
			l = append(l, a)
		}
		sort.Slice(l, func(i, j int) bool { return l[i].Mem > l[j].Mem })
		var top []string
		for _, a := range l[:min(3, len(l))] {
			top = append(top, fmt.Sprintf("%s (%.1f GB)", a.Name, float64(a.Mem)/1e9))
		}
		e.alert(Alert{Sev: 2, Kind: "memory", App: "Windows", Dedup: "memory|" + now.Format("2006-01-02 15"),
			Title: "Memory is almost full", Text: fmt.Sprintf("%.0f %% in use for one minute. The largest: %s.", mem, strings.Join(top, ", ")),
			Advice: "Close programs you do not need. Otherwise the PC becomes slow, and programs can crash."})
	}
	return
}

// leaking: über mindestens 20 Minuten fast nur gewachsen, um mindestens 1 GB
// und mindestens die Hälfte.
func leaking(m []uint64) bool {
	n := len(m)
	if n < 40 {
		return false
	}
	up := 0
	for i := 1; i < n; i++ {
		if m[i] > m[i-1] {
			up++
		}
	}
	return m[n-1] > m[0]+1e9 && float64(m[n-1]) > 1.5*float64(m[0]) && up*100 >= (n-1)*85
}

// ---- Autostart ----

func (e *Engine) checkBoot() {
	l := e.plat.StartEntries()
	e.mu.Lock()
	defer e.mu.Unlock()
	e.boot, e.bootAt = l, time.Now()
	now := map[string]string{}
	for _, x := range l {
		now[x.ID] = x.Cmd
	}
	if e.st.Boot == nil {
		e.st.Boot = now
		return
	}
	for _, x := range l {
		if old, ok := e.st.Boot[x.ID]; ok && old == x.Cmd || !e.st.Settings.Boot {
			continue
		}
		sev := 1
		if x.Signed == 2 || x.Signed == 3 {
			sev = 2
		}
		_, changed := e.st.Boot[x.ID]
		e.alert(Alert{Sev: sev, Kind: "boot", App: x.Name, File: x.Path, Cmd: cut(mask(x.Cmd), 600), Dedup: "boot|" + x.ID + x.Cmd,
			Title: x.Name + map[bool]string{false: " will start with Windows", true: " starts a different program with Windows"}[changed], Text: "New entry in " + x.Where + ".",
			Advice: "If you do not want this, turn it off under Protection, Starts with Windows."})
	}
	e.st.Boot = now
}
