package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const appVersion = "1.0.0"

// Call ist die einzige Schnittstelle der Oberfläche zum Kern.
func (e *Engine) Call(method string, raw json.RawMessage) (any, error) {
	var p struct {
		Key   string   `json:"key"`
		ID    int64    `json:"id"`
		UID   string   `json:"uid"`
		Tree  bool     `json:"tree"`
		On    bool     `json:"on"`
		Hours int      `json:"hours"`
		Kind  string   `json:"kind"`
		Path  string   `json:"path"`
		Q     string   `json:"q"`
		Op    string   `json:"op"`
		Level string   `json:"level"`
		Rule  Rule     `json:"rule"`
		Keys  []string `json:"keys"`
		Filter
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, err
		}
	}
	switch method {
	case "init":
		info := e.plat.Info()
		e.mu.Lock()
		defer e.mu.Unlock()
		info["version"] = appVersion
		info["warnings"] = e.warnings
		info["settings"] = e.st.Settings
		info["series"] = e.series
		info["born"] = e.st.Born
		info["dataDir"] = e.store.dir
		return info, nil

	case "alerts":
		e.mu.Lock()
		defer e.mu.Unlock()
		out := make([]Alert, 0, len(e.st.Alerts))
		for _, a := range e.st.Alerts {
			out = append(out, *a)
		}
		return out, nil
	case "alerts.read":
		e.mu.Lock()
		defer e.mu.Unlock()
		for _, a := range e.st.Alerts {
			if p.ID == 0 || a.ID == p.ID {
				a.Read = true
			}
		}
		e.alertRev++
		return true, nil
	case "alerts.clear":
		e.mu.Lock()
		defer e.mu.Unlock()
		e.st.Alerts = nil
		e.alertRev++
		return true, nil

	case "app.trust":
		e.mu.Lock()
		defer e.mu.Unlock()
		m := e.st.Apps[p.Key]
		if m == nil {
			m = &AppMem{First: time.Now().Unix()}
			if a := e.apps[p.Key]; a != nil {
				m.Name, m.Path = a.Name, a.Path
			}
			e.st.Apps[p.Key] = m
		}
		m.Trusted = p.On
		return true, nil
	case "app.pause":
		return true, e.pauseApp(p.Key, p.On)
	case "app.end":
		return true, e.endApp(p.Key)
	case "proc.pause":
		err := e.setPaused(p.UID, p.On)
		e.Save()
		return true, err
	case "proc.kill":
		if !p.Tree {
			return true, e.kill(p.UID)
		}
		if _, err := e.target(p.UID, "end"); err != nil {
			return nil, err
		}
		return true, e.each(e.tree(p.UID), e.kill)
	case "proc.priority":
		q, err := e.target(p.UID, "priority")
		if err != nil {
			return nil, err
		}
		return true, e.plat.Priority(q.PID, q.Start, p.Level)
	case "proc.modules":
		e.mu.Lock()
		q := e.procs[p.UID]
		var pid uint32
		var start int64
		if q != nil && q.live() {
			pid, start = q.PID, q.Start
		}
		e.mu.Unlock()
		if pid == 0 {
			return nil, fmt.Errorf("The process has already ended")
		}
		l, err := e.plat.Modules(pid, start)
		if err != nil {
			return nil, err
		}
		own, win := []string{}, 0
		for _, m := range l {
			if inWindows(m) {
				win++
			} else {
				own = append(own, m)
			}
		}
		sort.Strings(own)
		return map[string]any{"own": own, "win": win}, nil

	case "icons":
		e.mu.Lock()
		defer e.mu.Unlock()
		out := map[string]string{}
		for _, k := range p.Keys {
			if a := e.apps[k]; a != nil && a.File.Icon != "" {
				out[k] = a.File.Icon
			}
		}
		return out, nil

	case "procs":
		return e.list(p.Filter), nil
	case "proc":
		return e.detail(p.UID)
	case "usage":
		return e.usage(p.Hours), nil
	case "log":
		e.flushJournal(time.Now())
		l, more := e.jour.search(p.Q, p.Op, 300)
		if l == nil {
			l = []jline{}
		}
		return map[string]any{"rows": l, "more": more, "size": e.jour.size()}, nil

	case "rules":
		e.mu.Lock()
		defer e.mu.Unlock()
		out := make([]Rule, 0, len(e.st.Rules))
		for _, r := range e.st.Rules {
			out = append(out, *r)
		}
		return out, nil
	case "rule.preview":
		if err := p.Rule.check(); err != nil {
			return map[string]any{"error": err.Error()}, nil
		}
		return map[string]any{"hints": p.Rule.hints()}, nil
	case "rule.add":
		r := p.Rule
		if err := r.check(); err != nil {
			return nil, err
		}
		e.mu.Lock()
		e.st.NextID++
		r.ID, r.On, r.Hits, r.Last = e.st.NextID, true, 0, 0
		if r.Minutes > 0 {
			r.Expires = time.Now().Unix() + int64(r.Minutes)*60
		}
		e.st.Rules = append(e.st.Rules, &r)
		e.ruleRev++
		e.mu.Unlock()
		e.Save()
		return r.ID, nil
	case "rule.delete", "rule.toggle":
		e.mu.Lock()
		l := []*Rule{}
		for _, r := range e.st.Rules {
			if r.ID == p.ID {
				if method == "rule.delete" {
					continue
				}
				r.On, r.hot = p.On, nil
			}
			l = append(l, r)
		}
		e.st.Rules = l
		e.ruleRev++
		e.mu.Unlock()
		e.Save()
		return true, nil

	case "guard":
		return e.guardState(), nil
	case "guard.set":
		e.mu.Lock()
		if p.On && !e.st.Guard {
			e.st.GuardSince = time.Now().Unix()
		}
		e.st.Guard = p.On
		e.heldRev++
		e.mu.Unlock()
		e.Save()
		return true, nil
	case "guard.allow":
		return true, e.allow(strings.ToLower(p.Key))
	case "guard.forbid":
		e.mu.Lock()
		if m := e.st.Apps[strings.ToLower(p.Key)]; m != nil {
			m.Allowed, m.Held = false, true
		}
		e.heldRev++
		e.mu.Unlock()
		e.Save()
		return true, nil
	case "guard.folder":
		f := cleanPath(p.Path)
		if !fullPath(f) || len(f) < 4 {
			return nil, fmt.Errorf(`Enter the full path of a folder, for example D:\Projects`)
		}
		if fi, err := os.Stat(f); p.On && e.plat.Info()["demo"] != true && (err != nil || !fi.IsDir()) {
			return nil, fmt.Errorf("This folder does not exist: %s", f)
		}
		e.mu.Lock()
		l := []string{}
		for _, x := range e.st.Folders {
			if !strings.EqualFold(x, f) {
				l = append(l, x)
			}
		}
		if p.On {
			l = append(l, f)
		}
		e.st.Folders = l
		e.heldRev++
		var free []string
		for _, h := range e.st.Held { // was dort schon wartet, darf weiter
			if p.On && h.State == "held" && under(strings.ToLower(h.Path), strings.ToLower(f)) {
				free = append(free, h.UID)
			}
		}
		e.mu.Unlock()
		for _, id := range free {
			_ = e.setPaused(id, false)
		}
		e.Save()
		return true, nil
	case "boot":
		e.checkBoot()
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.boot == nil {
			return []StartEntry{}, nil
		}
		return e.boot, nil
	case "boot.set":
		if err := e.plat.SetStartEntry(p.Key, p.On); err != nil {
			return nil, err
		}
		e.checkBoot()
		return true, nil

	case "open":
		if p.Path == "" {
			p.Path = e.store.dir
			_ = os.MkdirAll(p.Path, 0o755)
		}
		return true, e.plat.OpenPath(p.Path)

	case "settings":
		e.mu.Lock()
		q := struct {
			Settings *Settings `json:"settings"`
		}{&Settings{}}
		*q.Settings = e.st.Settings
		if err := json.Unmarshal(raw, &q); err != nil || q.Settings == nil {
			e.mu.Unlock()
			return nil, fmt.Errorf("Invalid setting")
		}
		s := *q.Settings
		s.CPUPct = min(max(s.CPUPct, 5), 100)
		s.CPUMin = min(max(s.CPUMin, 1), 240)
		s.MemPct = min(max(s.MemPct, 50), 100)
		s.KeepDays = min(max(s.KeepDays, 1), 365)
		s.JournalDays = min(max(s.JournalDays, 1), 365)
		s.ListMin = min(max(s.ListMin, 1), 120)
		e.st.Settings = s
		e.mu.Unlock()
		e.Save()
		return s, nil
	case "autostart":
		return true, e.plat.SetAutostart(p.On)
	case "status":
		return map[string]any{"autostart": e.plat.Autostart(), "lost": e.plat.Lost(), "logSize": e.jour.size()}, nil
	case "export":
		return e.export(p.Kind, p.Hours, p.Filter, p.Q, p.Op)
	case "wipe":
		e.mu.Lock()
		e.st.Hours, e.st.Load = map[int64]map[string]*Use{}, map[int64]*LoadSum{}
		e.queue = nil
		e.mu.Unlock()
		e.jour.mu.Lock()
		e.jour.buf = nil
		for _, f := range e.jour.files() {
			_ = os.Remove(f)
		}
		e.jour.mu.Unlock()
		e.Save()
		return true, nil
	}
	return nil, fmt.Errorf("Unknown command %s", method)
}

func (e *Engine) guardState() map[string]any {
	e.mu.Lock()
	defer e.mu.Unlock()
	type ap struct {
		Key  string `json:"key"`
		Name string `json:"name"`
		Path string `json:"path"`
	}
	allowed := []ap{}
	for k, m := range e.st.Apps {
		if m.Allowed {
			allowed = append(allowed, ap{k, m.Name, m.Path})
		}
	}
	sort.Slice(allowed, func(i, j int) bool { return allowed[i].Key < allowed[j].Key })
	held := []HeldProc{}
	for _, h := range e.st.Held {
		held = append(held, *h)
	}
	f := e.st.Folders
	if f == nil {
		f = []string{}
	}
	return map[string]any{"on": e.st.Guard, "folders": f, "apps": allowed, "held": held}
}

type Filter struct {
	Text  string `json:"text"`
	Scope string `json:"scope"` // "", apps, unver, new, ended, win
	App   string `json:"app"`
	By    string `json:"by"` // gestartet von
	Sort  string `json:"sort"`
	Group string `json:"group"` // "", tree, app, by, user
	Limit int    `json:"limit"`
}

type pOut struct {
	UID    string  `json:"uid"`
	PID    uint32  `json:"pid"`
	App    string  `json:"app"`
	Par    string  `json:"par,omitempty"`
	By     string  `json:"by,omitempty"` // Programm des Startprozesses
	Name   string  `json:"name"`
	What   string  `json:"what,omitempty"`
	User   string  `json:"user,omitempty"`
	Elev   bool    `json:"elev,omitempty"`
	CPU    float64 `json:"cpu"`
	Mem    uint64  `json:"mem"`
	IO     uint64  `json:"io"`
	GPU    float64 `json:"gpu,omitempty"`
	VRAM   uint64  `json:"vram,omitempty"`
	Th     uint32  `json:"th"`
	T      int64   `json:"t"`
	End    int64   `json:"end,omitempty"`
	Exit   string  `json:"exit,omitempty"`
	Crash  string  `json:"crash,omitempty"`
	Title  string  `json:"title,omitempty"`
	Hung   bool    `json:"hung,omitempty"`
	Frozen bool    `json:"frozen,omitempty"`
	Paused bool    `json:"paused,omitempty"`
	Own    bool    `json:"own,omitempty"`
	Sys    bool    `json:"sys,omitempty"` // kein Eingriff möglich
	D      int     `json:"d,omitempty"`   // Tiefe im Baum
}

func (e *Engine) out(p *Proc) pOut {
	o := pOut{UID: p.UID, PID: p.PID, App: p.App, Par: p.Parent, By: e.by(p), Name: p.Name, What: p.What, User: p.User, Elev: p.Elev, CPU: r1(p.CPU), Mem: p.Mem, IO: p.RR + p.RW, GPU: r1(p.GPU), VRAM: p.VRAM, Th: p.Threads,
		Title: p.Title, Hung: p.Hung && time.Since(p.HungSince) > 4*time.Second, Frozen: p.Frozen, Own: p.Own}
	if !p.Began.IsZero() {
		o.T = p.Began.Unix()
	}
	if !p.live() {
		o.End = p.Ended.Unix()
		if p.HasExit {
			o.Exit = exitCode(p.Exit)
			if !p.Killed {
				o.Crash = crashText(p.Exit)
			}
		}
	}
	_, o.Paused = e.st.Paused[p.UID]
	if a := e.apps[p.App]; a != nil {
		o.Sys = p.PID <= 4 || a.Path == "" || systemNames[strings.ToLower(baseName(a.Path))] && inWindows(a.Path)
	}
	return o
}

// by: Programm, dessen Prozess diesen hier gestartet hat, auch das eigene.
func (e *Engine) by(p *Proc) string {
	if q := e.procs[p.Parent]; q != nil {
		return q.App
	}
	return p.Starter
}

func (e *Engine) match(p *Proc, f *Filter, q string, now time.Time) bool {
	if f.App != "" && f.App != p.App {
		return false
	}
	st := p.Starter
	if st == "" {
		st = "?"
	}
	if f.By != "" && f.By != st {
		return false
	}
	if f.Scope == "ended" {
		if p.live() {
			return false
		}
	} else if f.Scope == "new" {
		if p.Old {
			return false
		}
	} else if !p.live() {
		return false
	}
	a := e.apps[p.App]
	if (f.Scope == "apps" || f.Scope == "unver" || f.Scope == "win" || f.Scope == "bg") && (a == nil || e.zone(a) != f.Scope) {
		return false
	}
	if q == "" {
		return true
	}
	if fmt.Sprint(p.PID) == q {
		return true
	}
	hay := p.Name + "\n" + p.App + "\n" + p.What + "\n" + p.Cmd + "\n" + p.User + "\n" + p.Title
	if a != nil {
		hay += "\n" + a.Name + "\n" + a.File.Company
	}
	return strings.Contains(strings.ToLower(hay), q)
}

func (e *Engine) list(f Filter) map[string]any {
	if f.Limit <= 0 || f.Limit > 5000 {
		f.Limit = 600
	}
	q := strings.ToLower(strings.Trim(f.Text, `" `))
	now := time.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	hit := map[string]*Proc{}
	var l []*Proc
	for _, p := range e.procs {
		if e.match(p, &f, q, now) {
			l = append(l, p)
			hit[p.UID] = p
		}
	}
	name := func(k string) string {
		if a := e.apps[k]; a != nil {
			return strings.ToLower(a.Name)
		}
		return k
	}
	less := func(a, b *Proc) bool {
		var c float64
		switch f.Sort {
		case "cpu":
			c = b.CPU - a.CPU
		case "mem":
			c = float64(b.Mem) - float64(a.Mem)
		case "io":
			c = float64(b.RR+b.RW) - float64(a.RR+a.RW)
		case "gpu":
			c = b.GPU - a.GPU
			if c == 0 {
				c = float64(b.VRAM) - float64(a.VRAM)
			}
		case "t":
			c = float64(b.Start - a.Start)
			if f.Scope == "ended" {
				c = float64(b.Ended.UnixNano() - a.Ended.UnixNano())
			}
		case "by":
			if x, y := name(a.Starter), name(b.Starter); x != y {
				return x < y
			}
		}
		if c != 0 {
			return c < 0
		}
		if x, y := name(a.App), name(b.App); x != y {
			return x < y
		}
		return a.Start < b.Start || a.Start == b.Start && a.PID < b.PID
	}
	sort.Slice(l, func(i, j int) bool { return less(l[i], l[j]) })
	total := len(l)
	out := make([]pOut, 0, min(total, f.Limit))
	if f.Group == "tree" {
		kids := map[string][]*Proc{}
		var roots []*Proc
		for _, p := range l {
			if hit[p.Parent] != nil {
				kids[p.Parent] = append(kids[p.Parent], p)
			} else {
				roots = append(roots, p)
			}
		}
		var walk func(p *Proc, d int)
		walk = func(p *Proc, d int) {
			if len(out) >= f.Limit || d > 40 {
				return
			}
			o := e.out(p)
			o.D = d
			out = append(out, o)
			for _, k := range kids[p.UID] {
				walk(k, d+1)
			}
		}
		for _, p := range roots {
			walk(p, 0)
		}
	} else {
		for _, p := range l[:min(total, f.Limit)] {
			out = append(out, e.out(p))
		}
	}
	return map[string]any{"rows": out, "total": total}
}

func (e *Engine) detail(id string) (any, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.procs[id]
	if p == nil {
		return nil, nil
	}
	var chain []pOut
	seen := map[string]bool{p.UID: true}
	for q := e.procs[p.Parent]; q != nil && !seen[q.UID] && len(chain) < 12; q = e.procs[q.Parent] {
		seen[q.UID] = true
		chain = append([]pOut{e.out(q)}, chain...)
	}
	kids := []pOut{}
	for _, q := range e.procs {
		if q.Parent == p.UID {
			kids = append(kids, e.out(q))
		}
	}
	sort.Slice(kids, func(i, j int) bool {
		if (kids[i].End == 0) != (kids[j].End == 0) {
			return kids[i].End == 0
		}
		return kids[i].UID < kids[j].UID
	})
	if chain == nil {
		chain = []pOut{}
	}
	return map[string]any{"p": e.out(p), "cmd": p.Cmd, "session": p.Session, "handles": p.Handles, "commit": p.Commit, "total": p.Total / 1e4, "rb": p.RB, "wb": p.WB, "chain": chain, "kids": kids[:min(len(kids), 60)], "nkids": len(kids)}, nil
}

type useRow struct {
	Key  string `json:"key"`
	Name string `json:"name"`
	CPU  uint64 `json:"cpu"` // ms
	Mem  uint64 `json:"mem"` // Bytes im Mittel, während es lief
	Run  uint64 `json:"run"` // Sekunden
}

func (e *Engine) usage(hours int) map[string]any {
	if hours <= 0 {
		hours = 24
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	type bucket struct {
		T   int64   `json:"t"`
		CPU float64 `json:"cpu"`
		Mem float64 `json:"mem"`
		n   float64
	}
	bs := []bucket{}
	start := now.Truncate(time.Hour).Add(-time.Duration(hours-1) * time.Hour)
	next := func(t time.Time) time.Time { return t.Add(time.Hour) }
	if hours > 48 {
		y, m, d := now.Date()
		start = time.Date(y, m, d-hours/24+1, 0, 0, 0, 0, now.Location())
		next = func(t time.Time) time.Time { return t.AddDate(0, 0, 1) }
	}
	for t := start; !t.After(now); t = next(t) {
		bs = append(bs, bucket{T: t.Unix()})
	}
	for h, l := range e.st.Load {
		t := h * 3600
		if t < start.Unix()-1800 {
			continue
		}
		if i := sort.Search(len(bs), func(i int) bool { return bs[i].T > t+1800 }) - 1; i >= 0 {
			bs[i].CPU += l[0]
			bs[i].Mem += l[1]
			bs[i].n += l[2]
		}
	}
	for i := range bs {
		if n := bs[i].n; n > 0 {
			bs[i].CPU, bs[i].Mem = bs[i].CPU/n, bs[i].Mem/n
		}
	}
	tot := map[string]*Use{}
	for h, u := range e.st.Hours {
		if h*3600 < start.Unix()-1800 {
			continue
		}
		for k, v := range u {
			x := tot[k]
			if x == nil {
				x = &Use{}
				tot[k] = x
			}
			for i := range x {
				x[i] += v[i]
			}
		}
	}
	out := make([]useRow, 0, len(tot))
	for k, v := range tot {
		r := useRow{Key: k, Name: strings.TrimPrefix(baseName(k), "#"), CPU: v[0], Run: v[2]}
		if m := e.st.Apps[k]; m != nil && m.Name != "" {
			r.Name = m.Name
		} else if a := e.apps[k]; a != nil {
			r.Name = a.Name
		}
		if v[2] > 0 {
			r.Mem = v[1] * 1e6 / v[2]
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CPU != out[j].CPU {
			return out[i].CPU > out[j].CPU
		}
		return out[i].Key < out[j].Key
	})
	return map[string]any{"buckets": bs, "apps": out, "daily": hours > 48}
}

func csvSafe(s string) string {
	// Verhindert, dass Tabellenprogramme fremde Namen als Formel ausführen
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func (e *Engine) export(kind string, hours int, f Filter, q, op string) (any, error) {
	dir := filepath.Join(e.store.dir, "Export")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	rows := [][]string{}
	name := "Processes"
	tf := func(t int64) string {
		if t <= 0 {
			return ""
		}
		return time.Unix(t, 0).Format("2006-01-02 15:04:05")
	}
	switch kind {
	case "usage":
		name = "Usage"
		rows = append(rows, []string{"Program", "Program path", "CPU time (s)", "Average memory (bytes)", "Running time (s)"})
		for _, r := range e.usage(hours)["apps"].([]useRow) {
			rows = append(rows, []string{csvSafe(r.Name), csvSafe(r.Key), fmt.Sprint(r.CPU / 1000), fmt.Sprint(r.Mem), fmt.Sprint(r.Run)})
		}
	case "log":
		name = "StartLog"
		e.flushJournal(time.Now())
		rows = append(rows, []string{"Time", "Event", "Program", "Program path", "PID", "Started by", "User", "Command line", "Exit code", "Started at"})
		l, _ := e.jour.search(q, op, 50000)
		for _, x := range l {
			rows = append(rows, []string{tf(x.E), map[string]string{"s": "started", "e": "ended", "x": "crashed"}[x.K], csvSafe(x.N), csvSafe(x.A), fmt.Sprint(x.I), csvSafe(x.P), csvSafe(x.U), csvSafe(x.C), x.X, tf(x.T)})
		}
	default:
		rows = append(rows, []string{"Program", "Program path", "PID", "Task", "Started by", "User", "Administrator", "CPU (%)", "Memory (bytes)", "Disk (bytes/s)", "GPU (%)", "GPU memory (bytes)", "Threads", "Started", "Ended", "Exit code", "Command line"})
		f.Limit = 5000
		if f.Group == "tree" {
			f.Group = ""
		}
		for _, r := range e.list(f)["rows"].([]pOut) {
			e.mu.Lock()
			n, pt, by, cmd := r.Name, "", "", ""
			if a := e.apps[r.App]; a != nil {
				n, pt = a.Name, a.Path
			}
			if a := e.apps[r.By]; a != nil {
				by = a.Name
			}
			if p := e.procs[r.UID]; p != nil {
				cmd = mask(p.Cmd)
			}
			e.mu.Unlock()
			rows = append(rows, []string{csvSafe(n), csvSafe(pt), fmt.Sprint(r.PID), csvSafe(r.What), csvSafe(by), csvSafe(r.User), map[bool]string{true: "yes"}[r.Elev], fmt.Sprint(r.CPU), fmt.Sprint(r.Mem), fmt.Sprint(r.IO), fmt.Sprint(r.GPU), fmt.Sprint(r.VRAM), fmt.Sprint(r.Th), tf(r.T), tf(r.End), r.Exit, csvSafe(cmd)})
		}
	}
	file := filepath.Join(dir, name+"-"+time.Now().Format("2006-01-02_150405")+".csv")
	h, err := os.Create(file)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	_, _ = h.WriteString("\ufeff") // damit Excel die Umlaute erkennt
	w := csv.NewWriter(h)
	w.Comma = ';'
	if err := w.WriteAll(rows); err != nil {
		return nil, err
	}
	return file, nil
}
