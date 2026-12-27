package main

import (
	"fmt"
	"os"
	"strings"
	"time"
)

// Rule: „Wenn … dann …“. Eine echte Startsperre je Programm bräuchte einen
// Kernel-Treiber. Deshalb greift eine Regel gleich nach dem Start ein.
type Rule struct {
	ID      int64   `json:"id"`
	Name    string  `json:"name"`
	On      bool    `json:"on"`
	React   string  `json:"react"`  // alert, pause, end
	App     string  `json:"app"`    // Programmpfad, leer = alle
	Path    string  `json:"path"`   // Ordner, in dem das Programm liegt, leer = überall
	Op      string  `json:"op"`     // start, child, stop, crash, cpu, mem
	Limit   float64 `json:"limit"`  // Prozent oder GB
	Except  string  `json:"except"` // none, windows, trusted
	Expires int64   `json:"expires"`
	Hits    int     `json:"hits"`
	Last    int64   `json:"last"`
	Minutes int     `json:"minutes,omitempty"`
	hot     map[string]int
}

type reaction struct {
	uid  string
	what string // pause, end
	rule string
	held bool // durch den Startwächter
}

func (q *Rule) check() error {
	q.App, q.Path = cleanPath(q.App), cleanPath(q.Path)
	switch q.Op {
	case "start", "child":
	case "stop", "crash":
		if q.React != "alert" {
			return fmt.Errorf("The program has already ended at that point, so only alerts are possible")
		}
	case "cpu":
		if q.Limit < 1 || q.Limit > 100 {
			return fmt.Errorf("Enter a processor load between 1 and 100 percent")
		}
	case "mem":
		if q.Limit < .1 || q.Limit > 4096 {
			return fmt.Errorf("Enter an amount of memory in GB, at least 0.1")
		}
	default:
		return fmt.Errorf("Unknown event")
	}
	switch {
	case q.React != "alert" && q.React != "pause" && q.React != "end":
		return fmt.Errorf("Unknown reaction")
	case q.App != "" && !fullPath(q.App):
		return fmt.Errorf(`Enter the full path of the program, for example C:\Tools\app.exe`)
	case q.Path != "" && !fullPath(q.Path):
		return fmt.Errorf(`Enter the full path of the folder, for example C:\Users\You\Downloads`)
	case strings.ContainsAny(q.App+q.Path, `*?<>|`):
		return fmt.Errorf("Placeholders are not possible. A folder already includes everything inside it")
	case q.React != "alert" && q.Op != "child" && q.App != "" && protected(q.App):
		return fmt.Errorf("This is a Windows program. Pausing or ending it can crash the PC, so only alerts are possible")
	case q.React != "alert" && q.App == "" && q.Path == "" && (q.Op == "start" || q.Op == "child"):
		return fmt.Errorf("Choose a program or a folder, otherwise the rule would stop every program you open")
	}
	if exe, _ := os.Executable(); q.React != "alert" && q.App != "" && strings.EqualFold(q.App, exe) {
		return fmt.Errorf("This is Process Watch itself")
	}
	return nil
}

func (q *Rule) hints() []string {
	h := []string{}
	if q.React != "alert" && (q.Op == "start" || q.Op == "child") {
		h = append(h, "Process Watch steps in right after the start, usually within a second, not before it. A fast program can finish its work earlier.")
	}
	if q.React == "end" {
		h = append(h, "Unsaved work in the program is lost when it is ended.")
	}
	if q.React == "pause" {
		h = append(h, "A paused program does not respond until you resume or end it.")
	}
	if q.React != "alert" && q.App == "" {
		h = append(h, "Windows programs are never paused or ended.")
	}
	if q.App == "" && q.Path == "" && (q.Op == "start" || q.Op == "stop") {
		h = append(h, "Programs start and end all the time. Expect a lot of alerts, or choose a program or a folder.")
	}
	if q.Op == "cpu" {
		h = append(h, "100 percent means all processor cores together. The load has to stay above the limit for one minute.")
	}
	return h
}

// matches prüft, ob das Programm gemeint ist. Bei „child“ ist by der Starter.
func (q *Rule) matches(a *App, by string, trusted bool) bool {
	who := a.Path
	if q.Op == "child" {
		who = by
	}
	if !q.On || q.App != "" && !strings.EqualFold(q.App, who) {
		return false
	}
	if q.Path != "" && !under(strings.ToLower(a.Path), strings.ToLower(q.Path)) {
		return false
	}
	if q.App == "" || q.Op == "child" {
		if q.Except != "none" && protected(a.Path) || q.Except == "trusted" && trusted {
			return false
		}
	}
	return true
}

func (e *Engine) hit(q *Rule, a *App, p *Proc, title, text string, now time.Time) {
	q.Hits++
	q.Last = now.Unix()
	al := Alert{Sev: 2, Kind: "rule", App: a.Name, Key: a.Key, File: a.Path, Dedup: fmt.Sprintf("rule|%d|%s", q.ID, a.Key), Title: title, Text: text + " Rule: " + q.Name + ".",
		Advice: map[string]string{"alert": "You created this rule under Protection.", "pause": "The program is paused by your rule until you resume or end it.", "end": "The program is ended by your rule."}[q.React]}
	if q.React != "alert" && (protected(a.Path) || p != nil && p.Own) {
		al.Advice = "Windows programs and Process Watch itself are never paused or ended."
	}
	if p != nil {
		al.UID, al.Cmd = p.UID, cut(mask(p.Cmd), 600)
	}
	e.alert(al)
}

func (e *Engine) ruleEvent(op string, a *App, p *Proc, now time.Time) (out []reaction) {
	if p.Own {
		return
	}
	m := e.st.Apps[a.Key]
	for _, q := range e.st.Rules {
		if q.Op != op && !(op == "start" && q.Op == "child") {
			continue
		}
		by, byName := "", ""
		if s := e.procs[p.Parent]; s != nil && s.App != a.Key {
			if b := e.apps[s.App]; b != nil {
				by, byName = b.Path, b.Name
			}
		}
		if q.Op == "child" && by == "" || !q.matches(a, by, m != nil && m.Trusted) {
			continue
		}
		switch q.Op {
		case "start":
			e.hit(q, a, p, a.Name+" was started", a.Path+startedBy(byName)+".", now)
		case "child":
			e.hit(q, a, p, byName+" started "+a.Name, a.Path+".", now)
		case "stop":
			e.hit(q, a, p, a.Name+" has ended", a.Path+ranFor(p)+".", now)
		case "crash":
			e.hit(q, a, p, a.Name+" has crashed", crashText(p.Exit)+" ("+exitCode(p.Exit)+").", now)
		}
		if q.React != "alert" && !protected(a.Path) {
			out = append(out, reaction{uid: p.UID, what: q.React, rule: q.Name})
		}
	}
	return
}

func startedBy(n string) string {
	if n == "" {
		return ""
	}
	return ", started by " + n
}

func ranFor(p *Proc) string {
	if p.Began.IsZero() || p.Ended.IsZero() {
		return ""
	}
	return ", ran for " + p.Ended.Sub(p.Began).Round(time.Second).String()
}

// ruleTick prüft die Grenzen für CPU und Speicher.
func (e *Engine) ruleTick(now time.Time) (out []reaction) {
	for _, q := range e.st.Rules {
		if !q.On || q.Op != "cpu" && q.Op != "mem" {
			continue
		}
		if q.hot == nil {
			q.hot = map[string]int{}
		}
		for _, a := range e.apps {
			m := e.st.Apps[a.Key]
			over := a.CPU >= q.Limit
			if q.Op == "mem" {
				over = float64(a.Mem) >= q.Limit*1e9
			}
			if a.N == 0 || !over || !q.matches(a, "", m != nil && m.Trusted) {
				delete(q.hot, a.Key)
				continue
			}
			q.hot[a.Key]++
			need := 60
			if q.Op == "mem" {
				need = 3
			}
			if q.hot[a.Key] != need && q.hot[a.Key]%600 != 0 {
				continue
			}
			if q.Op == "cpu" {
				e.hit(q, a, nil, a.Name+" keeps the processor busy", fmt.Sprintf("Above %g %% for one minute, now %.0f %%.", q.Limit, a.CPU), now)
			} else {
				e.hit(q, a, nil, a.Name+" uses a lot of memory", fmt.Sprintf("%.1f GB, your limit is %g GB.", float64(a.Mem)/1e9, q.Limit), now)
			}
			if q.React != "alert" && !protected(a.Path) {
				for _, p := range e.pids {
					if p.App == a.Key && !p.Own {
						out = append(out, reaction{uid: p.UID, what: q.React, rule: q.Name})
					}
				}
			}
		}
	}
	return
}

func (e *Engine) expireRules(now time.Time) {
	l := e.st.Rules[:0]
	for _, r := range e.st.Rules {
		if r.Expires > 0 && r.Expires <= now.Unix() {
			e.ruleRev++
			continue
		}
		l = append(l, r)
	}
	e.st.Rules = l
}

// ---- Eingreifen ----

func (e *Engine) react(req []reaction) {
	for _, r := range req {
		var err error
		if r.what == "end" {
			err = e.kill(r.uid)
		} else {
			err = e.setPaused(r.uid, true)
		}
		e.mu.Lock()
		p := e.procs[r.uid]
		if r.held {
			for _, h := range e.st.Held {
				if h.UID == r.uid && h.State == "held" && err != nil {
					h.State = "failed"
					if p == nil || !p.live() {
						h.State = "gone"
					}
				}
			}
			e.heldRev++
		}
		if err != nil && p != nil && p.live() {
			a := e.apps[p.App]
			n, key, path := p.Name, p.App, ""
			if a != nil {
				n, path = a.Name, a.Path
			}
			e.alert(Alert{Sev: 2, Kind: "pause", App: n, Key: key, File: path, UID: p.UID, Dedup: "reactfail|" + key,
				Title: n + " could not be " + map[string]string{"pause": "paused", "end": "ended"}[r.what], Text: strings.TrimSuffix(err.Error(), ".") + ". " + r.rule, Advice: "End the program yourself if you do not trust it."})
		}
		e.mu.Unlock()
	}
}

// target liefert einen laufenden Prozess, wenn ein Eingriff erlaubt ist.
func (e *Engine) target(id string, verb string) (*Proc, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.procs[id]
	if p == nil || !p.live() {
		return nil, fmt.Errorf("The process has already ended")
	}
	path := ""
	if a := e.apps[p.App]; a != nil {
		path = a.Path
	}
	switch {
	case p.Own:
		return nil, fmt.Errorf("This is Process Watch itself")
	case p.PID <= 4 || path == "":
		return nil, fmt.Errorf("Windows protects this process")
	case verb == "pause" && protected(path):
		return nil, fmt.Errorf("Windows programs cannot be paused, because that can freeze the PC")
	case systemNames[strings.ToLower(baseName(path))] && inWindows(path):
		return nil, fmt.Errorf("This is a Windows system process. Changing it can crash the PC")
	}
	c := *p
	return &c, nil
}

func (e *Engine) kill(id string) error {
	p, err := e.target(id, "end")
	if err != nil {
		return err
	}
	e.mu.Lock()
	if q := e.procs[id]; q != nil {
		q.Killed = true
	}
	e.mu.Unlock()
	if err := e.plat.Kill(p.PID, p.Start); err != nil {
		e.mu.Lock()
		if q := e.procs[id]; q != nil {
			q.Killed = false
		}
		e.mu.Unlock()
		return err
	}
	e.mu.Lock()
	if q := e.procs[id]; q != nil && q.live() {
		for _, h := range e.st.Held {
			if h.UID == id && h.State == "held" {
				h.State = "ended"
				e.heldRev++
			}
		}
		e.end(q, time.Now(), 0, false)
	}
	e.mu.Unlock()
	return nil
}

func (e *Engine) setPaused(id string, on bool) error {
	p, err := e.target(id, "pause")
	if err != nil {
		if !on {
			e.mu.Lock()
			delete(e.st.Paused, id)
			e.mu.Unlock()
		}
		return err
	}
	e.mu.Lock()
	_, was := e.st.Paused[id]
	e.mu.Unlock()
	if was == on { // Windows zählt mit: doppelt angehalten braucht zwei Fortsetzungen
		return nil
	}
	if err := e.plat.Suspend(p.PID, p.Start, on); err != nil {
		return err
	}
	e.mu.Lock()
	if on {
		e.st.Paused[id] = p.App
	} else {
		delete(e.st.Paused, id)
		for _, h := range e.st.Held {
			if h.UID == id && h.State == "held" {
				h.State = "allowed"
				e.heldRev++
			}
		}
	}
	e.mu.Unlock()
	return nil
}

func (e *Engine) procsOf(key string) (ids []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, p := range e.pids {
		if p.App == key && !p.Own {
			ids = append(ids, p.UID)
		}
	}
	return
}

func (e *Engine) pauseApp(key string, on bool) error {
	return e.each(e.procsOf(key), func(id string) error { return e.setPaused(id, on) })
}

func (e *Engine) endApp(key string) error {
	return e.each(e.procsOf(key), e.kill)
}

// each: Erfolg, sobald mindestens ein Prozess erreicht wurde.
func (e *Engine) each(ids []string, f func(string) error) error {
	if len(ids) == 0 {
		return fmt.Errorf("This program has no running process")
	}
	done, last := 0, error(nil)
	for _, id := range ids {
		if err := f(id); err != nil {
			if !strings.HasSuffix(err.Error(), "already ended") {
				last = err
			}
		} else {
			done++
		}
	}
	e.Save()
	if done == 0 && last != nil {
		return last
	}
	return nil
}

// tree: der Prozess und alles, was er gestartet hat, Kinder zuerst.
func (e *Engine) tree(id string) (out []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	kids := map[string][]string{}
	for _, p := range e.procs {
		kids[p.Parent] = append(kids[p.Parent], p.UID)
	}
	seen := map[string]bool{}
	var walk func(string)
	walk = func(u string) {
		if seen[u] {
			return
		}
		seen[u] = true
		for _, k := range kids[u] {
			walk(k)
		}
		if p := e.procs[u]; p != nil && p.live() && !p.Own {
			out = append(out, u)
		}
	}
	walk(id)
	return
}

// ---- Startwächter ----

// guard hält ein neues Programm ohne gültige Signatur an, bis entschieden ist.
func (e *Engine) guard(a *App, p *Proc, now time.Time) []reaction {
	m := e.st.Apps[a.Key]
	if !e.st.Guard || !unsigned(a) || protected(a.Path) || p.Own || !p.live() || m == nil || m.Allowed || m.Trusted || !(m.Held || m.First >= e.st.GuardSince) {
		return nil
	}
	low := strings.ToLower(a.Path)
	for _, f := range e.st.Folders {
		if under(low, strings.ToLower(f)) {
			return nil
		}
	}
	m.Held = true
	par := ""
	if b := e.apps[p.Starter]; b != nil {
		par = b.Name
	}
	e.st.Held = append([]*HeldProc{{UID: p.UID, Key: a.Key, Name: a.Name, Path: a.Path, Cmd: cut(mask(p.Cmd), 600), Parent: par, Time: now.Unix(), State: "held"}}, e.st.Held...)
	if len(e.st.Held) > 200 {
		e.st.Held = e.st.Held[:200]
	}
	e.heldRev++
	e.alert(Alert{Sev: 2, Kind: "held", App: a.Name, Key: a.Key, File: a.Path, UID: p.UID, Cmd: cut(mask(p.Cmd), 600), Dedup: "held|" + p.UID,
		Title: a.Name + " is waiting for your decision", Text: "The launch guard paused this new program. " + a.Path + startedBy(par) + ". " + sigText(a),
		Advice: "Allow it if you know it and started it yourself. Otherwise end it."})
	return []reaction{{uid: p.UID, what: "pause", rule: "Launch guard", held: true}}
}

func (e *Engine) allow(key string) error {
	e.mu.Lock()
	m := e.st.Apps[key]
	if m == nil {
		m = &AppMem{First: time.Now().Unix(), Path: key, Name: baseName(key)}
		if a := e.apps[key]; a != nil {
			m.Name, m.Path = a.Name, a.Path
		}
		e.st.Apps[key] = m
	}
	m.Allowed = true
	var ids []string
	for _, h := range e.st.Held {
		if h.Key == key && h.State == "held" {
			ids = append(ids, h.UID)
		}
	}
	e.heldRev++
	e.mu.Unlock()
	var last error
	for _, id := range ids {
		if err := e.setPaused(id, false); err != nil {
			last = err
		}
	}
	e.Save()
	return last
}
