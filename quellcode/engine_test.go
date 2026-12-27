package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func setup(t *testing.T) (*Engine, *Sim) {
	s := NewSim()
	e := NewEngine(s, t.TempDir())
	e.st.Born -= 86400
	e.scan(time.Now(), true)
	work(e)
	return e, s
}

// work erledigt, was sonst der Hintergrundprüfer macht.
func work(e *Engine) {
	for {
		select {
		case k := <-e.fileQ:
			e.mu.Lock()
			a := e.apps[k]
			e.mu.Unlock()
			fi := e.plat.File(a.Path)
			e.mu.Lock()
			a.File, a.fileDone = fi, true
			r := e.det.fileKnown(a)
			e.mu.Unlock()
			e.react(r)
		default:
			return
		}
	}
}

func kinds(e *Engine) string {
	s := ""
	for _, a := range e.st.Alerts {
		s += a.Kind + "|" + a.Title + "\n"
	}
	return s
}

func call(t *testing.T, e *Engine, m string, p any) error {
	b, _ := json.Marshal(p)
	_, err := e.Call(m, b)
	return err
}

func (s *Sim) run(ppid uint32, path, cmd string, secs int, exit uint32) *simProc {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.spawn(ppid, path, cmd, 1, 10, secs, exit)
}

func TestTreeAndStarter(t *testing.T) {
	e, _ := setup(t)
	if len(e.st.Alerts) != 0 {
		t.Error("Alte Prozesse dürfen nichts melden:", kinds(e))
	}
	p := e.pids[8100]
	if e.apps[p.Starter].Path != s3+`WindowsPowerShell\v1.0\powershell.exe` || e.apps[e.pids[4134].Starter].Path != `C:\Windows\explorer.exe` {
		t.Error("Starter falsch", p.Starter)
	}
	if n := len(e.tree(e.pids[8044].UID)); n != 5 {
		t.Error("Baum:", n)
	}
}

func TestGuard(t *testing.T) {
	e, s := setup(t)
	known := `C:\Users\Demo\AppData\Local\Temp\7zS4A\helper_x64.exe`
	_ = call(t, e, "guard.set", map[string]any{"on": true})
	e.st.GuardSince++ // im Test zählt sonst dieselbe Sekunde
	s.run(5012, known, "", 0, 0)
	signed := s.run(5012, pf+`Blender Foundation\Blender\blender.exe`, "", 0, 0)
	e.scan(time.Now(), false)
	work(e)
	if len(e.st.Paused) != 0 || signed.stopped {
		t.Fatal("Bekannte und signierte Programme dürfen laufen")
	}
	e.st.GuardSince -= 2
	bad := s.run(4120, `C:\Users\Demo\Downloads\invoice_viewer.exe`, "", 0, 0)
	e.scan(time.Now(), false)
	work(e)
	if !bad.stopped || len(e.st.Held) != 1 || e.st.Held[0].State != "held" {
		t.Fatal("nicht angehalten", kinds(e))
	}
	key := strings.ToLower(bad.path)
	if err := call(t, e, "guard.allow", map[string]any{"key": key}); err != nil || bad.stopped || e.st.Held[0].State != "allowed" || len(e.st.Paused) != 0 {
		t.Fatal("Erlauben:", err, e.st.Held[0])
	}
	again := s.run(4120, bad.path, "", 0, 0)
	e.scan(time.Now(), false)
	if again.stopped {
		t.Error("Erlaubtes Programm wieder angehalten")
	}
	_ = call(t, e, "guard.forbid", map[string]any{"key": key})
	third := s.run(4120, bad.path, "", 0, 0)
	e.scan(time.Now(), false)
	if !third.stopped {
		t.Error("Nach dem Entfernen muss wieder gefragt werden")
	}
	_ = call(t, e, "guard.folder", map[string]any{"path": `D:\DEV`, "on": true})
	own := s.run(8060, `D:\DEV\Garden_Pump\build\flash_tool.exe`, "", 0, 0)
	e.scan(time.Now(), false)
	work(e)
	if own.stopped {
		t.Error("Ordner ist ausgenommen")
	}
}

func TestRules(t *testing.T) {
	e, s := setup(t)
	exe := pf + `Blender Foundation\Blender\blender.exe`
	if err := call(t, e, "rule.add", map[string]any{"rule": Rule{Name: "b", App: exe, Op: "start", React: "end", Except: "windows"}}); err != nil {
		t.Fatal(err)
	}
	p := s.run(5012, exe, "", 0, 0)
	e.scan(time.Now(), false)
	if !p.dead || !strings.Contains(kinds(e), "rule|") {
		t.Error("Regel greift nicht", kinds(e))
	}
	for _, r := range []Rule{{Op: "start", React: "end"}, {Op: "start", React: "end", App: s3 + "svchost.exe"}, {Op: "crash", React: "pause"}, {Op: "cpu", React: "alert"}, {Op: "start", React: "end", Path: "temp"}} {
		if r.check() == nil {
			t.Errorf("Regel hätte abgelehnt werden müssen: %+v", r)
		}
	}
	// Speichergrenze für alle: Windows bleibt verschont
	if err := call(t, e, "rule.add", map[string]any{"rule": Rule{Name: "m", Op: "mem", Limit: .2, React: "pause", Except: "none"}}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i := 0; i < 4; i++ {
		e.mu.Lock()
		r := e.ruleTick(now)
		e.mu.Unlock()
		e.react(r)
	}
	for _, x := range s.ps {
		if x.stopped && protected(x.path) {
			t.Error("Windows-Programm angehalten:", x.path)
		}
		if strings.HasSuffix(x.path, "python.exe") && !x.stopped {
			t.Error("Python nicht angehalten")
		}
	}
	if e.kill(e.pids[780].UID) == nil || e.kill(e.pids[5012].UID) == nil || e.setPaused(e.pids[3380].UID, true) == nil {
		t.Error("Systemprozess nicht geschützt")
	}
}

func TestDetect(t *testing.T) {
	e, s := setup(t)
	ps := s3 + `WindowsPowerShell\v1.0\powershell.exe`
	s.run(8060, s3+"cmd.exe", ` /c vssadmin.exe delete shadows /all /quiet`, 0, 0)
	s.run(8060, `C:\Users\Demo\AppData\svch0st.exe`, "", 0, 0)
	s.run(8060, `C:\Users\Demo\AppData\lsass.exe`, "", 0, 0)
	s.run(5012, `C:\Users\Demo\Downloads\Rechnung.pdf.exe`, "", 0, 0)
	s.run(7300, ps, " -NoProfile", 0, 0)
	s.run(8060, ps, " -w hidden -enc "+psEncode("iwr https://example.com"), 1, 0) // nur über Ereignisse sichtbar
	s.run(8060, `C:\T\crash.exe`, "", 1, 0xC0000005)
	s.run(8054, pf+`Microsoft VS Code\Code.exe`, ` "vssadmin delete shadows.txt"`, 0, 0)
	e.scan(time.Now(), true)
	work(e)
	k := kinds(e)
	for _, w := range []string{"deletes your restore points", "looks almost like svchost.exe", "lsass.exe is running from the wrong place", "pretends to be a document", "Word opened PowerShell", "hidden or disguised command", "crash.exe has crashed"} {
		if strings.Count(k, w) != 1 {
			t.Errorf("fehlt oder doppelt: %s\n%s", w, k)
		}
	}
	e.flushJournal(time.Now())
	if l, _ := e.jour.search("crash", "x", 10); len(l) != 1 || l[0].X != "0xC0000005" {
		t.Errorf("Protokoll: %+v", l)
	}
	if l, _ := e.jour.search("vssadmin", "s", 10); len(l) != 2 || l[0].P == "" {
		t.Errorf("Protokoll: %+v", l)
	}
	var m []uint64
	for i := 0; i < 50; i++ {
		m = append(m, 1e9+uint64(i)*4e7)
	}
	if !leaking(m) || leaking(m[:20]) || leaking(make([]uint64, 60)) {
		t.Error("leaking")
	}
}

func TestPidReuse(t *testing.T) {
	e, s := setup(t)
	old := e.pids[9900]
	s.mu.Lock()
	for _, p := range s.ps {
		if p.pid == 9900 {
			p.path, p.start = pf+`Git\cmd\git.exe`, toFt(time.Now())
		}
	}
	s.mu.Unlock()
	e.scan(time.Now(), true)
	if old.live() || e.pids[9900] == old || e.kill(old.UID) == nil {
		t.Error("Neue Nummer mit altem Prozess verwechselt")
	}
}

func TestRestart(t *testing.T) {
	e, s := setup(t)
	id := e.pids[8100].UID
	if err := e.setPaused(id, true); err != nil {
		t.Fatal(err)
	}
	e.st.Paused["999-1"] = "weg"
	e.Save()
	f := NewEngine(s, e.store.dir)
	f.scan(time.Now(), true)
	if len(f.st.Paused) != 1 || f.st.Paused[id] == "" {
		t.Error("Angehaltene Prozesse nach Neustart:", f.st.Paused)
	}
}
