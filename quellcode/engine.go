package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Proc ist ein laufender oder vor Kurzem beendeter Prozess.
type Proc struct {
	UID       string
	PID, PPID uint32
	Start     int64 // wie in Snap
	Began     time.Time
	Ended     time.Time
	App       string // Schlüssel des Programms
	Name      string
	Cmd       string
	User      string
	What      string // verständlicher Zusatz: Skript, Dienst, Browser-Aufgabe
	Elev      bool
	Services  []string
	Session   uint32
	Parent    string // UID
	Starter   string // Programm, das den ersten Prozess dieses Programms gestartet hat
	Depth     int    // so viele Prozesse in Folge aus einem anderen Programm
	Old       bool   // lief schon vor Process Watch
	Own       bool   // Process Watch selbst oder seine Anzeige
	Exit      uint32
	HasExit   bool
	Killed    bool // von hier aus beendet
	CPU       float64
	Mem       uint64
	Commit    uint64
	RR, RW    uint64
	RB, WB    uint64
	Total     uint64
	Threads   uint32
	Handles   uint32
	Frozen    bool
	Title     string
	Hung      bool
	HungSince time.Time
	GPU       float64
	VRAM      uint64
	prev      Snap
	seen      bool // in einer Momentaufnahme gesehen
	cmdDone   bool
	logNew    bool
}

func (p *Proc) live() bool { return p.Ended.IsZero() }

type App struct {
	Key, Name, Path string
	Services        []string
	File            FileInfo
	fileDone        bool
	Window          bool
	CPU             float64
	Mem             uint64
	RR, RW          uint64
	GPU             float64
	VRAM            uint64
	N               int // laufende Prozesse
	Threads         uint32
	Starts          int // seit Process Watch läuft
	Crashes         int
	Spark           []float64
	mem10           []uint64 // Speicher alle 30 s, höchstens 60 Werte
	hot             int      // Sekunden über der CPU-Grenze
	Fresh           time.Time
}

const maxEnded = 4000

type Engine struct {
	plat  Platform
	store *Store

	mu       sync.Mutex
	st       *State
	procs    map[string]*Proc
	pids     map[uint32]*Proc // laufende
	apps     map[string]*App
	cmds     map[uint32]ProcEvent // Befehlszeile kam vor dem Start-Ereignis an
	sys      SysLoad
	series   [][2]float64 // CPU und Speicher in Prozent je Sekunde, max. 600
	gpuOK    bool
	alertRev int
	ruleRev  int
	heldRev  int
	warnings []string
	det      detector
	jour     *journal
	queue    []logRef // noch nicht im Protokoll
	exeLow   string
	lost     uint64
	lostNow  bool
	first    bool
	last     time.Time
	memHigh  int
	boot     []StartEntry
	bootAt   time.Time

	scanMu sync.Mutex // immer nur eine Momentaufnahme zur Zeit
	fileQ  chan string
	quit   chan struct{}
	once   sync.Once

	OnTick  func([]byte)
	OnAlert func(*Alert)
}

func NewEngine(p Platform, dir string) *Engine {
	exe, _ := os.Executable()
	e := &Engine{plat: p, store: &Store{dir: dir}, procs: map[string]*Proc{}, pids: map[uint32]*Proc{}, apps: map[string]*App{}, cmds: map[uint32]ProcEvent{},
		fileQ: make(chan string, 4096), quit: make(chan struct{}), exeLow: strings.ToLower(exe), first: true}
	e.st = e.store.Load()
	e.jour = &journal{dir: filepath.Join(dir, "Journal")}
	e.det.init()
	return e
}

func uid(pid uint32, start int64) string { return fmt.Sprintf("%d-%x", pid, start) }

// ft rechnet Windows-Zeit (100 ns seit 1601) um.
func ft(t int64) time.Time {
	const epoch = 116444736000000000
	return time.Unix((t-epoch)/1e7, (t-epoch)%1e7*100)
}

func toFt(t time.Time) int64 { return t.UnixNano()/100 + 116444736000000000 }

func (e *Engine) Start() {
	e.warnings = e.plat.Start()
	go e.fileWorker()
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		e.Tick(time.Now())
		for n := 1; ; n++ {
			select {
			case <-e.quit:
				return
			case <-t.C:
			}
			e.Tick(time.Now())
			if n%60 == 0 {
				e.flushJournal(time.Now())
				e.Save()
			}
			if n%60 == 5 {
				go e.checkBoot()
			}
			if n == 15 || n == 60 || n%3600 == 0 {
				e.mu.Lock()
				log.Printf("%d processes, %d programs, %d alerts, %d events lost, gpu %v", len(e.pids), len(e.apps), len(e.st.Alerts), e.lost, e.gpuOK)
				e.mu.Unlock()
			}
		}
	}()
	// Zwischen den Takten nur nach neuen Prozessen sehen, solange jemand
	// schnell eingreifen will: Startwächter oder Regeln.
	go func() {
		t := time.NewTicker(200 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-e.quit:
				return
			case <-t.C:
			}
			e.mu.Lock()
			need := !e.first && e.st.Guard
			for _, r := range e.st.Rules {
				need = need || !e.first && r.On && r.Op == "start" && r.React != "alert"
			}
			e.mu.Unlock()
			if need {
				e.scan(time.Now(), false)
			}
		}
	}()
}

func (e *Engine) Stop() {
	e.once.Do(func() {
		close(e.quit)
		e.plat.Stop()
		e.flushJournal(time.Now())
		e.Save()
	})
}

func (e *Engine) Save() {
	e.mu.Lock()
	cut := time.Now().Add(-time.Duration(max(1, e.st.Settings.KeepDays))*24*time.Hour).Unix() / 3600
	for h, u := range e.st.Hours {
		if h < cut {
			delete(e.st.Hours, h)
			continue
		}
		if len(u) > 400 {
			trimUse(u, 300)
		}
	}
	for h := range e.st.Load {
		if h < cut {
			delete(e.st.Load, h)
		}
	}
	if len(e.st.Apps) > 6000 { // Installationsprogramme mit Zufallsnamen nicht ewig merken
		old := time.Now().Add(-60 * 24 * time.Hour).Unix()
		for k, m := range e.st.Apps {
			if m.Last < old && !m.Trusted && !m.Allowed && !m.Held {
				delete(e.st.Apps, k)
			}
		}
	}
	b, err := json.Marshal(e.st)
	e.mu.Unlock()
	if err == nil {
		if err = e.store.Save(b); err != nil {
			log.Println("State not saved:", err)
		}
	}
}

func trimUse(u map[string]*Use, keep int) {
	l := make([]string, 0, len(u))
	for k := range u {
		if k != "Other" {
			l = append(l, k)
		}
	}
	sort.Slice(l, func(i, j int) bool { return u[l[i]][0]+u[l[i]][1]/100 > u[l[j]][0]+u[l[j]][1]/100 })
	rest := u["Other"]
	if rest == nil {
		rest = &Use{}
		u["Other"] = rest
	}
	for _, k := range l[min(keep, len(l)):] {
		rest[0] += u[k][0]
		rest[1] += u[k][1]
		rest[2] = max(rest[2], u[k][2])
		delete(u, k)
	}
}

func (e *Engine) fileWorker() {
	for {
		select {
		case <-e.quit:
			return
		case key := <-e.fileQ:
			e.mu.Lock()
			a := e.apps[key]
			path := ""
			if a != nil {
				path = a.Path
			}
			e.mu.Unlock()
			if path == "" {
				continue
			}
			fi := e.plat.File(path)
			e.mu.Lock()
			a.File, a.fileDone = fi, true
			if fi.Desc != "" {
				a.Name = fi.Desc
				if m := e.st.Apps[key]; m != nil {
					m.Name = fi.Desc
				}
			}
			req := e.det.fileKnown(a)
			e.mu.Unlock()
			e.react(req)
		}
	}
}

func has(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func (e *Engine) learning(now time.Time) int64 {
	return max(0, e.st.Born+learnSeconds-now.Unix())
}

// ---- Prozesse aufnehmen ----

func (e *Engine) app(path, name string, now time.Time) *App {
	key := strings.ToLower(path)
	if key == "" {
		if name == "" {
			name = "Unknown program"
		}
		key = "#" + strings.ToLower(name)
	}
	a := e.apps[key]
	if a == nil {
		a = &App{Key: key, Name: name, Path: path}
		if name == "" {
			a.Name = baseName(path)
		}
		if path == "" {
			a.fileDone = true
			a.File.Signed = 1
			if !kernelNames[strings.ToLower(name)] {
				a.File.Signed = 0
			}
		} else {
			select {
			case e.fileQ <- key:
			default:
			}
		}
		e.apps[key] = a
	}
	return a
}

// Prozesse des Kernels, die keine eigene Datei haben.
var kernelNames = map[string]bool{"system": true, "registry": true, "memory compression": true, "memcompression": true, "secure system": true}

type bornProc struct {
	s Snap
	m Meta
}

// add legt einen neuen Prozess an. Aufruf nur mit Sperre.
func (e *Engine) add(b bornProc, old bool, now time.Time) (*Proc, []reaction) {
	s, m := b.s, b.m
	if s.Name == "" && s.PID == 4 {
		s.Name = "System"
	}
	if c, ok := e.cmds[s.PID]; ok && abs(c.Time-s.Start) < 5e7 {
		if m.Cmd == "" {
			m.Cmd = c.Cmd
		}
		if m.User == "" {
			m.User = c.User
		}
		delete(e.cmds, s.PID)
	}
	a := e.app(m.Path, s.Name, now)
	p := &Proc{UID: uid(s.PID, s.Start), PID: s.PID, PPID: s.PPID, Start: s.Start, Began: ft(s.Start), App: a.Key, Name: s.Name, Cmd: m.Cmd, User: m.User, Elev: m.Elevated,
		Services: m.Services, Session: s.Session, Old: old, prev: s}
	if p.Name == "" {
		p.Name = baseName(m.Path)
	}
	if s.Start == 0 {
		p.Began = time.Time{}
	}
	if q := e.pids[s.PID]; q != nil && q.UID != p.UID { // Nummer neu vergeben
		e.end(q, now, 0, false)
	}
	if par := e.parent(s.PPID, s.Start); par != nil {
		p.Parent, p.Own = par.UID, par.Own
		if par.App == a.Key {
			p.Starter = par.Starter
		} else {
			p.Starter = par.App
		}
	}
	p.Own = p.Own || s.PID == uint32(os.Getpid())
	p.What = explain(p, a)
	for _, x := range p.Services {
		if !has(a.Services, x) {
			a.Services = append(a.Services, x)
		}
	}
	e.procs[p.UID], e.pids[p.PID] = p, p
	mem := e.st.Apps[a.Key]
	fresh := mem == nil
	if fresh && a.Path != "" {
		mem = &AppMem{First: now.Unix(), Name: a.Name, Path: a.Path}
		e.st.Apps[a.Key] = mem
	}
	if mem != nil {
		mem.Last = now.Unix()
	}
	if old {
		return p, nil
	}
	a.Starts++
	a.Fresh = now
	e.logStart(p, a)
	req := e.det.started(e, a, p, fresh, now)
	return p, append(req, e.ruleEvent("start", a, p, now)...)
}

func abs(n int64) int64 {
	if n < 0 {
		return -n
	}
	return n
}

// parent findet den Startprozess. Windows vergibt Nummern neu, deshalb zählt
// nur ein Prozess, der älter ist als das Kind.
func (e *Engine) parent(pid uint32, start int64) *Proc {
	if q := e.pids[pid]; q != nil && q.Start <= start {
		return q
	}
	var best *Proc
	for _, q := range e.procs {
		if q.PID == pid && q.Start <= start && !q.live() && toFt(q.Ended) >= start-2e7 && (best == nil || q.Start > best.Start) {
			best = q
		}
	}
	return best
}

func (e *Engine) end(p *Proc, at time.Time, code uint32, hasCode bool) {
	first := p.live()
	if first {
		p.Ended = at
		p.CPU, p.RR, p.RW, p.GPU = 0, 0, 0, 0
		p.Hung = false
		e.queue = append(e.queue, logRef{p, "e"})
		if e.pids[p.PID] == p {
			delete(e.pids, p.PID)
		}
		delete(e.st.Paused, p.UID)
		for _, h := range e.st.Held {
			if h.UID == p.UID && h.State == "held" {
				h.State = "gone"
				e.heldRev++
			}
		}
	}
	if hasCode && !p.HasExit {
		p.Exit, p.HasExit, p.Ended = code, true, at
		if a := e.apps[p.App]; a != nil {
			if t := crashText(code); t != "" && !p.Killed {
				a.Crashes++
				e.det.crash(e, a, p, t)
				e.ruleEvent("crash", a, p, at)
			}
		}
	}
	if first {
		if a := e.apps[p.App]; a != nil {
			e.ruleEvent("stop", a, p, at)
		}
	}
}

func (e *Engine) byStart(pid uint32, start int64) *Proc {
	if p := e.procs[uid(pid, start)]; p != nil {
		return p
	}
	if p := e.pids[pid]; p != nil && abs(p.Start-start) < 1e6 { // Rundung
		return p
	}
	return nil
}

// scan gleicht mit der Momentaufnahme von Windows ab. full: Verbrauch messen.
func (e *Engine) scan(now time.Time, full bool) {
	e.scanMu.Lock()
	defer e.scanMu.Unlock()
	evs := e.plat.Events()
	snaps := e.plat.Snapshot()
	sort.Slice(snaps, func(i, j int) bool { return snaps[i].Start < snaps[j].Start })

	// Angaben zu neuen Prozessen ohne Sperre holen
	var born []bornProc
	e.mu.Lock()
	for _, s := range snaps {
		if e.procs[uid(s.PID, s.Start)] == nil {
			born = append(born, bornProc{s: s})
		}
	}
	known := map[string]bool{}
	for _, b := range born {
		known[uid(b.s.PID, b.s.Start)] = true
	}
	for _, v := range evs {
		if v.Kind == evStart && !known[uid(v.PID, v.Start)] && e.byStart(v.PID, v.Start) == nil {
			known[uid(v.PID, v.Start)] = true
			born = append(born, bornProc{s: Snap{PID: v.PID, PPID: v.PPID, Start: v.Start, Name: baseName(v.Path)}, m: Meta{Path: v.Path}})
		}
	}
	first := e.first
	e.mu.Unlock()
	for i := range born {
		m := e.plat.Meta(born[i].s.PID, born[i].s.Start)
		if m.Path != "" || born[i].m.Path == "" {
			born[i].m = m
		}
	}
	sort.SliceStable(born, func(i, j int) bool { return born[i].s.Start < born[j].s.Start })

	var win map[uint32]Window
	var gpu map[uint32]Gpu
	gok := false
	var sys SysLoad
	if full {
		win = e.plat.Windows()
		gpu, gok = e.plat.Gpus()
		sys = e.plat.Load()
	}

	e.mu.Lock()
	var req []reaction
	for _, v := range evs {
		if v.Kind == evCmd {
			e.cmds[v.PID] = v
		}
	}
	at := map[uint32]Snap{}
	for _, s := range snaps {
		at[s.PID] = s
	}
	for _, b := range born {
		_, r := e.add(b, first, now)
		req = append(req, r...)
	}
	if first {
		for id := range e.st.Paused { // nur behalten, was noch derselbe Prozess ist
			if e.procs[id] == nil {
				delete(e.st.Paused, id)
			}
		}
		for _, h := range e.st.Held {
			if h.State == "held" && e.procs[h.UID] == nil {
				h.State = "gone"
			}
		}
	}
	for _, v := range evs {
		switch v.Kind {
		case evCmd: // Prozess war schon angelegt, die Befehlszeile kommt nach
			if p := e.pids[v.PID]; p != nil && abs(p.Start-v.Time) < 5e7 {
				if p.Cmd == "" {
					p.Cmd = v.Cmd
					if a := e.apps[p.App]; a != nil {
						p.What = explain(p, a)
						if !p.Old {
							e.det.command(e, a, p, now)
						}
					}
				}
				if p.User == "" {
					p.User = v.User
				}
				delete(e.cmds, v.PID)
			}
		case evStop:
			if p := e.byStart(v.PID, v.Start); p != nil {
				e.end(p, ft(v.Time), v.Exit, true)
			}
		}
	}
	for pid, c := range e.cmds {
		if toFt(now)-c.Time > 10e7 {
			delete(e.cmds, pid)
		}
	}
	for _, p := range e.pids {
		if s, ok := at[p.PID]; ok && s.Start == p.Start {
			p.seen = true
			if s.PPID != p.PPID {
				p.PPID = s.PPID
			}
		} else if p.seen || now.Sub(p.Began) > 3*time.Second {
			e.end(p, now, 0, false)
		}
	}
	if full {
		dt := now.Sub(e.last).Seconds()
		if e.last.IsZero() || dt <= 0 {
			dt = 0
		}
		e.measure(at, win, gpu, dt, now)
		e.sys, e.gpuOK = sys, gok
		e.last = now
	}
	e.first = false
	e.mu.Unlock()
	e.react(req)
}

func (e *Engine) measure(at map[uint32]Snap, win map[uint32]Window, gpu map[uint32]Gpu, dt float64, now time.Time) {
	cores := float64(max(1, len(e.sys.Cores)))
	hour := now.Unix() / 3600
	hu := e.st.Hours[hour]
	if hu == nil {
		hu = map[string]*Use{}
		e.st.Hours[hour] = hu
	}
	for _, a := range e.apps {
		a.CPU, a.Mem, a.RR, a.RW, a.GPU, a.VRAM, a.N, a.Threads = 0, 0, 0, 0, 0, 0, 0, 0
	}
	ms := map[string]float64{}
	for _, p := range e.pids {
		s, ok := at[p.PID]
		if !ok || s.Start != p.Start {
			continue
		}
		a := e.apps[p.App]
		used := float64(0)
		if dt > 0 && s.CPU >= p.prev.CPU {
			used = float64(s.CPU-p.prev.CPU) / 1e4
			p.CPU = min(100, used/10/dt/cores)
			p.RR, p.RW = uint64(float64(sub(s.RB, p.prev.RB))/dt), uint64(float64(sub(s.WB, p.prev.WB))/dt)
		}
		p.prev = s
		p.Mem, p.Commit, p.Total, p.RB, p.WB = s.Mem, s.Commit, s.CPU, s.RB, s.WB
		p.Threads, p.Handles, p.Frozen = s.Threads, s.Handles, s.Frozen
		w, ok := win[p.PID]
		p.Title = w.Title
		if w.Hung && !p.Hung {
			p.HungSince = now
		}
		p.Hung = w.Hung && !p.Frozen
		if ok {
			a.Window = true
		}
		g := gpu[p.PID]
		p.GPU, p.VRAM = g.Load, g.Mem
		a.CPU += p.CPU
		a.Mem += p.Mem
		a.RR += p.RR
		a.RW += p.RW
		a.GPU = min(100, a.GPU+p.GPU)
		a.VRAM += p.VRAM
		a.Threads += p.Threads
		a.N++
		ms[a.Key] += used
	}
	if dt > 0 && dt < 5 { // nach dem Ruhezustand keine Riesenschritte
		for k, v := range ms {
			u := hu[k]
			if u == nil {
				u = &Use{}
				hu[k] = u
			}
			u[0] += uint64(v + .5)
			u[1] += uint64(float64(e.apps[k].Mem) / 1e6 * dt)
			u[2] += uint64(dt + .5)
		}
	}
}

func sub(a, b uint64) uint64 {
	if a < b {
		return 0
	}
	return a - b
}

func (e *Engine) Tick(now time.Time) {
	e.scan(now, true)
	lost := e.plat.Lost()

	e.mu.Lock()
	e.lostNow = lost > e.lost
	e.lost = lost
	mp := float64(0)
	if e.sys.MemTotal > 0 {
		mp = float64(e.sys.MemUsed) / float64(e.sys.MemTotal) * 100
	}
	e.series = append(e.series, [2]float64{r1(e.sys.CPU), r1(mp)})
	if len(e.series) > 600 {
		e.series = e.series[len(e.series)-600:]
	}
	h := now.Unix() / 3600
	l := e.st.Load[h]
	if l == nil {
		l = &LoadSum{}
		e.st.Load[h] = l
	}
	l[0] += e.sys.CPU
	l[1] += mp
	l[2]++
	for _, a := range e.apps {
		a.Spark = append(a.Spark, r1(a.CPU))
		if len(a.Spark) > 60 {
			a.Spark = a.Spark[1:]
		}
		if now.Unix()%30 == 0 && a.N > 0 {
			a.mem10 = append(a.mem10, a.Mem)
			if len(a.mem10) > 60 {
				a.mem10 = a.mem10[1:]
			}
		} else if a.N == 0 {
			a.mem10 = nil
		}
	}
	req := e.det.tick(e, mp, now)
	req = append(req, e.ruleTick(now)...)
	e.prune(now)
	e.expireRules(now)
	var msg []byte
	if e.OnTick != nil {
		msg, _ = json.Marshal(e.snapshot(now, mp))
	}
	e.mu.Unlock()
	e.react(req)
	if msg != nil {
		e.OnTick(msg)
	}
}

func r1(f float64) float64 { return float64(int(f*10+.5)) / 10 }

func (e *Engine) prune(now time.Time) {
	if now.Unix()%5 != 0 {
		return
	}
	keep := time.Duration(max(1, e.st.Settings.ListMin)) * time.Minute
	var ended []*Proc
	for id, p := range e.procs {
		if p.live() {
			continue
		}
		if now.Sub(p.Ended) > keep {
			delete(e.procs, id)
		} else {
			ended = append(ended, p)
		}
	}
	if len(ended) > maxEnded {
		sort.Slice(ended, func(i, j int) bool { return ended[i].Ended.Before(ended[j].Ended) })
		for _, p := range ended[:len(ended)-maxEnded*9/10] {
			delete(e.procs, p.UID)
		}
	}
	use := map[string]bool{}
	for _, p := range e.procs {
		use[p.App], use[p.Starter] = true, true
	}
	for k, a := range e.apps {
		if !use[k] && a.fileDone {
			delete(e.apps, k)
			delete(e.det.pend, k)
		}
	}
}

// ---- Ausgabe ----

type linkOut struct {
	A   string  `json:"a"` // Starter, "?" wenn schon beendet
	P   string  `json:"p"`
	Z   string  `json:"z"`
	CPU float64 `json:"cpu"`
	Mem uint64  `json:"mem"`
	N   int     `json:"n"`
	New bool    `json:"new,omitempty"`
}

type aOut struct {
	Key     string    `json:"key"`
	Name    string    `json:"name"`
	Path    string    `json:"path"`
	Exe     string    `json:"exe"`
	Company string    `json:"company,omitempty"`
	Signed  int       `json:"signed"`
	Z       string    `json:"z"`
	Svc     []string  `json:"svc,omitempty"`
	CPU     float64   `json:"cpu"`
	Mem     uint64    `json:"mem"`
	RD      uint64    `json:"rd"`
	RU      uint64    `json:"ru"`
	GPU     float64   `json:"gpu,omitempty"`
	VRAM    uint64    `json:"vram,omitempty"`
	N       int       `json:"n"`
	Threads uint32    `json:"th"`
	Starts  int       `json:"starts,omitempty"`
	Crashes int       `json:"crashes,omitempty"`
	Spark   []float64 `json:"spark"`
	First   int64     `json:"first"`
	Trusted bool      `json:"trusted,omitempty"`
	Paused  bool      `json:"paused,omitempty"`
	Hung    bool      `json:"hung,omitempty"`
	Sys     bool      `json:"sys,omitempty"`
	Own     bool      `json:"own,omitempty"`
	Icon    bool      `json:"icon,omitempty"`
	By      []string  `json:"by,omitempty"`
}

// zone: wohin das Programm in Live und auf der Karte gehört.
func (e *Engine) zone(a *App) string {
	m := e.st.Apps[a.Key]
	switch {
	case (a.File.Signed == 2 || a.File.Signed == 3) && !winOwn(a.Path) && (m == nil || !m.Trusted):
		return "unver"
	case winOwn(a.Path) || a.Path == "" && kernelNames[strings.TrimPrefix(a.Key, "#")] || a.Path == "" && systemNames[strings.TrimPrefix(a.Key, "#")]:
		return "win"
	case a.Window:
		return "apps"
	}
	return "bg"
}

func (e *Engine) snapshot(now time.Time, mp float64) map[string]any {
	links := map[string]*linkOut{}
	by := map[string][]string{}
	paused, hung, own := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for id := range e.st.Paused {
		if p := e.procs[id]; p != nil && p.live() {
			paused[p.App] = true
		}
	}
	started := 0
	for _, p := range e.procs {
		if !p.Old && now.Sub(p.Began) < 10*time.Minute {
			started++
		}
		if !p.live() {
			continue
		}
		a := e.apps[p.App]
		hung[p.App] = hung[p.App] || p.Hung && now.Sub(p.HungSince) > 4*time.Second
		own[p.App] = own[p.App] || p.Own
		st := p.Starter
		if st == "" {
			st = "?"
		}
		if !has(by[p.App], st) {
			by[p.App] = append(by[p.App], st)
		}
		if p.PID == 4 {
			continue
		}
		z := e.zone(a)
		if e.st.Settings.Quiet && z == "win" && a.CPU < 1 && a.Mem < 500e6 && !paused[a.Key] {
			continue
		}
		k := st + "\n" + p.App
		l := links[k]
		if l == nil {
			l = &linkOut{A: st, P: p.App, Z: z}
			links[k] = l
		}
		l.CPU += p.CPU
		l.Mem += p.Mem
		l.N++
		l.New = l.New || !p.Old && now.Sub(p.Began) < 45*time.Second
	}
	ls := make([]*linkOut, 0, len(links))
	for _, l := range links {
		l.CPU = r1(l.CPU)
		ls = append(ls, l)
	}
	sort.Slice(ls, func(i, j int) bool { return ls[i].A+ls[i].P < ls[j].A+ls[j].P })
	as := make([]aOut, 0, len(e.apps))
	running, unver := 0, 0
	for _, a := range e.apps {
		o := aOut{Key: a.Key, Name: a.Name, Path: a.Path, Exe: baseName(a.Path), Company: a.File.Company, Signed: a.File.Signed, Z: e.zone(a), Svc: a.Services, CPU: r1(a.CPU), Mem: a.Mem, RD: a.RR, RU: a.RW,
			GPU: r1(a.GPU), VRAM: a.VRAM, N: a.N, Threads: a.Threads, Starts: a.Starts, Crashes: a.Crashes, Spark: a.Spark, Icon: a.File.Icon != "", Sys: protected(a.Path), Paused: paused[a.Key], Hung: hung[a.Key], Own: own[a.Key], By: by[a.Key]}
		if a.Path == "" {
			o.Exe = a.Name
		}
		sort.Strings(o.By)
		if m := e.st.Apps[a.Key]; m != nil {
			o.First, o.Trusted = m.First, m.Trusted
		}
		if a.N > 0 {
			running++
			if o.Z == "unver" {
				unver++
			}
		}
		as = append(as, o)
	}
	sort.Slice(as, func(i, j int) bool { return as[i].Key < as[j].Key })
	unread, worst := 0, -1
	for _, a := range e.st.Alerts {
		if !a.Read {
			unread++
			worst = max(worst, a.Sev)
		}
	}
	held := []HeldProc{}
	for _, h := range e.st.Held {
		if h.State == "held" {
			held = append(held, *h)
		}
	}
	return map[string]any{"t": now.Unix(), "cpu": r1(e.sys.CPU), "mem": r1(mp), "sys": e.sys, "gpu": e.gpuOK, "links": ls, "apps": as, "unread": unread, "worst": worst, "alertRev": e.alertRev, "ruleRev": e.ruleRev,
		"heldRev": e.heldRev, "held": held, "guard": e.st.Guard, "procs": len(e.pids), "running": running, "unver": unver, "started": started, "lost": e.lostNow, "learn": e.learning(now)}
}
