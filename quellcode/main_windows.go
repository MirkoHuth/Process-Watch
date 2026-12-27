//go:build windows

package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"
	"unsafe"

	webview2 "github.com/jchv/go-webview2"
	"github.com/jchv/go-webview2/webviewloader"
	"golang.org/x/sys/windows"
)

func msgBox(text string, flags uint32) int32 {
	t, _ := windows.UTF16PtrFromString(text)
	c, _ := windows.UTF16PtrFromString(windowTitle)
	r, _ := windows.MessageBox(0, t, c, flags)
	return r
}

func main() {
	runtime.LockOSThread()
	demo, hiddenStart, check := false, false, ""
	for _, a := range os.Args[1:] {
		switch {
		case a == "--demo":
			demo = true
		case a == "--tray":
			hiddenStart = true
		case strings.HasPrefix(a, "--selbsttest="):
			check = strings.TrimPrefix(a, "--selbsttest=")
		}
	}
	base, err := os.UserCacheDir() // %LOCALAPPDATA%
	if err != nil {
		base = os.TempDir()
	}
	dir := filepath.Join(base, "ProcessWatch")
	if demo {
		dir = filepath.Join(base, "ProcessWatch-Demo")
	}
	_ = os.MkdirAll(dir, 0o755)
	if fi, e := os.Stat(filepath.Join(dir, "processwatch.log")); e == nil && fi.Size() > 1<<20 {
		_ = os.Remove(filepath.Join(dir, "processwatch.log"))
	}
	if lf, e := os.OpenFile(filepath.Join(dir, "processwatch.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); e == nil {
		log.SetOutput(lf)
		_ = debug.SetCrashOutput(lf, debug.CrashOptions{})
	}
	if check != "" {
		selfTest(check)
		return
	}

	mn, _ := windows.UTF16PtrFromString(`Local\ProcessWatch-Einzelinstanz` + map[bool]string{true: "-Demo"}[demo])
	if _, e := windows.CreateMutex(nil, false, mn); e == windows.ERROR_ALREADY_EXISTS {
		cls, _ := windows.UTF16PtrFromString("webview")
		t, _ := windows.UTF16PtrFromString(windowTitle)
		if h, _, _ := pFindWindow.Call(uintptr(unsafe.Pointer(cls)), uintptr(unsafe.Pointer(t))); h != 0 {
			pPostMessage.Call(h, wmShowMe, 0, 0)
		}
		return
	}
	if v, e := webviewloader.GetInstalledVersion(); e != nil || v == "" {
		if msgBox("Process Watch needs the Microsoft Edge WebView2 runtime to show its window. It is missing on this PC.\n\nOpen Microsoft's download page?", 0x4|0x30) == 6 {
			verb, _ := windows.UTF16PtrFromString("open")
			u, _ := windows.UTF16PtrFromString("https://developer.microsoft.com/microsoft-edge/webview2/")
			_ = windows.ShellExecute(0, verb, u, nil, nil, 1)
		}
		return
	}

	var plat Platform
	if demo {
		plat = NewSim()
	} else {
		plat = newWinPlatform()
	}
	eng := NewEngine(plat, dir)

	// Fenstergröße an Skalierung und Arbeitsfläche anpassen
	dpi := uintptr(96)
	if pDpiForSystem.Find() == nil {
		dpi, _, _ = pDpiForSystem.Call()
	}
	var area struct{ l, t, r, b int32 }
	pSysParams.Call(0x30, 0, uintptr(unsafe.Pointer(&area)), 0)
	ww, hh := int32(1380*int(dpi)/96), int32(880*int(dpi)/96)
	if aw := area.r - area.l; aw > 0 {
		ww, hh = min(ww, aw), min(hh, area.b-area.t)
	}
	wv := webview2.NewWithOptions(webview2.WebViewOptions{DataPath: filepath.Join(dir, "WebView"), AutoFocus: true,
		WindowOptions: webview2.WindowOptions{Title: windowTitle, Width: uint(ww), Height: uint(hh), IconId: 1, Center: true}})
	if wv == nil {
		msgBox("The window could not be opened. Details are in "+filepath.Join(dir, "processwatch.log"), 0x10)
		return
	}
	hwnd := uintptr(wv.Window())
	pSetWindowPos.Call(hwnd, 0, uintptr(area.l+(area.r-area.l-ww)/2), uintptr(area.t+(area.b-area.t-hh)/2), uintptr(ww), uintptr(hh), 0x14)
	wv.SetSize(980*int(dpi)/96, 620*int(dpi)/96, webview2.HintMin)

	quit := func() {}
	t := &tray{tip: windowTitle}
	t.Locked = func() bool { eng.mu.Lock(); defer eng.mu.Unlock(); return eng.st.Guard }
	t.HideOnClose = func() bool { eng.mu.Lock(); defer eng.mu.Unlock(); return eng.st.Settings.Tray }
	t.OnLock = func() {
		on := !t.Locked()
		go func() {
			text, sev := "New programs without a valid signature are paused until you decide.", 1
			if !on {
				text = "New programs start without a check again."
			}
			b, _ := json.Marshal(map[string]any{"on": on})
			if _, err := eng.Call("guard.set", b); err != nil {
				text, sev = err.Error(), 2
			}
			wv.Dispatch(func() { t.balloon("Launch guard", text, sev) })
		}()
	}
	t.OnEnd = eng.Stop
	t.OnBalloon = func() { wv.Eval("window.__goto&&__goto('alerts')") }
	quit = func() { t.remove(); wv.Terminate() }
	t.OnQuit = func() { quit() }
	t.attach(hwnd)
	if hiddenStart {
		pShowWindow.Call(hwnd, 0)
	}

	_ = wv.Bind("pwCall", func(id float64, method, params string) {
		if method == "ui.dark" {
			v := uint32(0)
			if params == "true" {
				v = 1
			}
			_ = windows.DwmSetWindowAttribute(windows.HWND(hwnd), 20, unsafe.Pointer(&v), 4)
			return
		}
		go func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("Call %s: %v\n%s", method, r, debug.Stack())
				}
			}()
			v, err := eng.Call(method, json.RawMessage(params))
			out := map[string]any{"v": v}
			if err != nil {
				out["e"] = err.Error()
			}
			b, _ := json.Marshal(out)
			js := fmt.Sprintf("__reply(%d,%s)", int64(id), b)
			wv.Dispatch(func() { wv.Eval(js) })
		}()
	})
	eng.OnTick = func(b []byte) {
		wv.Dispatch(func() {
			if t.visible() {
				wv.Eval("window.__tick&&__tick(" + string(b) + ")")
			}
		})
		eng.mu.Lock()
		s := eng.series[len(eng.series)-1]
		eng.mu.Unlock()
		tip := windowTitle + fmt.Sprintf("\nProcessor %.0f %%\nMemory %.0f %%", s[0], s[1])
		wv.Dispatch(func() { t.setTip(tip) })
	}
	eng.OnAlert = func(a *Alert) { wv.Dispatch(func() { t.balloon(a.Title, a.Text, a.Sev) }) }

	eng.Start()
	for _, x := range eng.warnings {
		log.Println(x)
	}
	wv.SetHtml(page())
	wv.Run()
	t.remove()
	eng.Stop()
}

func human(n uint64) string {
	f := float64(n)
	for _, u := range []string{"B", "KB", "MB"} {
		if f < 1000 {
			if u == "B" || f >= 100 {
				return fmt.Sprintf("%.0f %s", f, u)
			}
			return fmt.Sprintf("%.1f %s", f, u)
		}
		f /= 1000
	}
	return fmt.Sprintf("%.1f GB", f)
}

// selfTest prüft lesend alle Windows-Schnittstellen und schreibt einen Bericht
// ohne Befehlszeilen und Benutzernamen.
func selfTest(file string) {
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f+"\r\n", a...) }
	p("Process Watch %s, Selbsttest %s", appVersion, time.Now().Format(time.DateTime))
	v, err := webviewloader.GetInstalledVersion()
	p("WebView2: %s %v", v, err)
	w := newWinPlatform()
	warn := w.Start()
	p("Administrator: %v, Ereignisse: %v, Befehlszeilen: %v, Warnungen: %v", w.admin, w.etw != nil, w.cmd != nil, warn)
	w.Load()
	time.Sleep(time.Second)
	t0 := time.Now()
	l := w.Snapshot()
	p("Prozesse: %d in %v", len(l), time.Since(t0))
	sy := w.Load()
	p("CPU %.1f %% auf %d Kernen, Speicher %s von %s, zugesichert %s von %s", sy.CPU, len(sy.Cores), human(sy.MemUsed), human(sy.MemTotal), human(sy.CommitUsed), human(sy.CommitTotal))
	path, cmd, user, elev, svc, frozen := 0, 0, 0, 0, 0, 0
	t0 = time.Now()
	for _, s := range l {
		m := w.Meta(s.PID, s.Start)
		for _, x := range []struct {
			on bool
			n  *int
		}{{m.Path != "", &path}, {m.Cmd != "", &cmd}, {m.User != "", &user}, {m.Elevated, &elev}, {len(m.Services) > 0, &svc}, {s.Frozen, &frozen}} {
			if x.on {
				*x.n++
			}
		}
		if m.Path == "" {
			p("  ohne Pfad: %d %s", s.PID, s.Name)
		}
	}
	p("Angaben in %v: Pfad %d, Befehlszeile %d, Benutzer %d, Administrator %d, Dienste %d, angehalten %d", time.Since(t0), path, cmd, user, elev, svc, frozen)
	if exe, e := os.Executable(); e == nil {
		fi := w.File(exe)
		p("Eigene Datei: %s, Signatur %d, Symbol %d Byte", fi.Desc, fi.Signed, len(fi.Icon))
	}
	fi := w.File(filepath.Join(sysDir(), "cmd.exe"))
	p("cmd.exe: %s | %s | Signatur %d", fi.Desc, fi.Company, fi.Signed)
	win := w.Windows()
	p("Programme mit Fenster: %d", len(win))
	p("Autostart-Einträge: %d", len(w.StartEntries()))
	// Kurzlebiger Prozess mit bekanntem Rückgabewert, dann anhalten und beenden
	_ = hidden("cmd.exe", "/c", "exit 7").Run()
	c := hidden("cmd.exe", "/c", "pause")
	in, _ := c.StdinPipe()
	if e := c.Start(); e == nil {
		time.Sleep(300 * time.Millisecond)
		find := func() (s Snap) {
			for _, x := range w.Snapshot() {
				if int(x.PID) == c.Process.Pid {
					s = x
				}
			}
			return
		}
		s := find()
		e1 := w.Suspend(s.PID, s.Start, true)
		f1 := find().Frozen
		e2 := w.Suspend(s.PID, s.Start, false)
		f2 := find().Frozen
		p("Anhalten: %v %v, fortsetzen: %v %v, falsche Startzeit abgelehnt: %v", e1, f1, e2, f2, w.Kill(s.PID, s.Start+1e8) != nil)
		p("Beenden: %v", w.Kill(s.PID, s.Start))
		_ = c.Wait()
		_ = in.Close()
	}
	time.Sleep(3500 * time.Millisecond)
	g, ok := w.Gpus()
	p("Grafikprozessor: %v, %d Prozesse", ok, len(g))
	n := map[int]int{}
	for _, e := range w.Events() {
		n[e.Kind]++
		if int(e.PPID) == os.Getpid() || e.Kind == evStop && e.Exit == 7 {
			p("  Ereignis Art %d, Pfad %s, Befehl %d Zeichen, Ende %d", e.Kind, baseName(e.Path), len(e.Cmd), e.Exit)
		}
	}
	p("Ereignisse: %d Starts, %d Enden, %d Befehlszeilen, verloren: %d", n[evStart], n[evStop], n[evCmd], w.Lost())
	w.Stop()
	_ = os.WriteFile(file, []byte(b.String()), 0o644)
}
