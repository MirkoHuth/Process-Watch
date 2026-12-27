package main

import (
	"bufio"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Das Protokoll hält fest, welches Programm wann von wem gestartet wurde und
// wie es endete.
const journalCap = 100 << 20 // je Tag

type jline struct {
	T int64  `json:"t"` // Start
	E int64  `json:"e"` // Zeitpunkt des Eintrags
	K string `json:"k"` // s gestartet, e beendet, x abgestürzt
	I uint32 `json:"i"` // PID
	A string `json:"a"`
	N string `json:"n"`
	C string `json:"c,omitempty"`
	P string `json:"p,omitempty"` // gestartet von
	U string `json:"u,omitempty"`
	X string `json:"x,omitempty"` // Rückgabewert
	W bool   `json:"w,omitempty"` // zum ersten Mal gesehen
}

type journal struct {
	dir string
	mu  sync.Mutex
	buf []jline
}

func (j *journal) add(l jline) {
	j.mu.Lock()
	if len(j.buf) < 100000 {
		j.buf = append(j.buf, l)
	}
	j.mu.Unlock()
}

func (j *journal) file(t time.Time) string {
	return filepath.Join(j.dir, "starts-"+t.Format("2006-01-02")+".jsonl")
}

func (j *journal) flush(now time.Time) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(j.buf) == 0 {
		return
	}
	l := j.buf
	j.buf = nil
	_ = os.MkdirAll(j.dir, 0o755)
	f, err := os.OpenFile(j.file(now), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		log.Println("Start log:", err)
		return
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && fi.Size() > journalCap {
		return
	}
	w := bufio.NewWriter(f)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for _, x := range l {
		_ = enc.Encode(x)
	}
	_ = w.Flush()
}

func (j *journal) files() []string {
	l, _ := filepath.Glob(filepath.Join(j.dir, "starts-*.jsonl"))
	sort.Sort(sort.Reverse(sort.StringSlice(l)))
	return l
}

func (j *journal) clean(days int, now time.Time) {
	cut := j.file(now.AddDate(0, 0, -max(0, days)))
	for _, f := range j.files() {
		if f < cut {
			_ = os.Remove(f)
		}
	}
}

func (j *journal) size() (n int64) {
	for _, f := range j.files() {
		if fi, err := os.Stat(f); err == nil {
			n += fi.Size()
		}
	}
	return
}

// search liefert die neuesten Treffer zuerst. Alle Wörter müssen vorkommen.
func (j *journal) search(q, op string, limit int) (out []jline, more bool) {
	words := strings.Fields(strings.ToLower(strings.Trim(q, `" `)))
	if strings.ContainsAny(q, `\:`) { // Pfad mit Leerzeichen als Ganzes suchen
		words = []string{strings.ToLower(strings.Trim(q, `" `))}
	}
	for _, name := range j.files() {
		f, err := os.Open(name)
		if err != nil {
			continue
		}
		var day []jline
		s := bufio.NewScanner(f)
		s.Buffer(make([]byte, 64<<10), 1<<20)
	next:
		for s.Scan() {
			var l jline
			if json.Unmarshal(s.Bytes(), &l) != nil {
				continue
			}
			if op == "n" && !l.W || op == "s" && l.K != "s" || op == "e" && l.K == "s" || op == "x" && l.K != "x" {
				continue
			}
			hay := strings.ToLower(l.N + "\n" + l.A + "\n" + l.P + "\n" + l.C + "\n" + l.U)
			for _, w := range words {
				if !strings.Contains(hay, w) {
					continue next
				}
			}
			day = append(day, l)
			if len(day) > 4*limit { // nur das Ende des Tages wird gebraucht
				day = append(day[:0], day[len(day)-limit:]...)
				more = true
			}
		}
		_ = f.Close()
		for i := len(day) - 1; i >= 0; i-- {
			if len(out) == limit {
				return out, true
			}
			out = append(out, day[i])
		}
	}
	return out, more && len(out) >= limit
}

func (e *Engine) logStart(p *Proc, a *App) {
	m := e.st.Apps[a.Key]
	p.logNew = m != nil && time.Now().Unix()-m.First < 2 && a.Starts == 1
	e.queue = append(e.queue, logRef{p, "s"})
}

type logRef struct {
	p *Proc
	k string
}

// flushJournal schreibt erst beim Speichern: Bis dahin sind Beschreibung und
// Befehlszeile meist bekannt.
func (e *Engine) flushJournal(now time.Time) {
	e.mu.Lock()
	on, cmd, days := e.st.Settings.Journal, e.st.Settings.JournalCmd, e.st.Settings.JournalDays
	l := e.queue
	e.queue = nil
	var out []jline
	for _, r := range l {
		p := r.p
		x := jline{T: p.Began.Unix(), E: p.Began.Unix(), K: r.k, I: p.PID, A: p.App, N: p.Name, U: p.User, W: p.logNew && r.k == "s"}
		if a := e.apps[p.App]; a != nil {
			x.N = a.Name
		}
		if b := e.apps[p.Starter]; b != nil {
			x.P = b.Name
		}
		if cmd {
			x.C = cut(mask(p.Cmd), 2000)
		}
		if r.k == "e" {
			x.E = p.Ended.Unix()
			if p.HasExit {
				x.X = exitCode(p.Exit)
				if crashText(p.Exit) != "" && !p.Killed {
					x.K = "x"
				}
			}
		}
		out = append(out, x)
	}
	e.mu.Unlock()
	if !on {
		return
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].E < out[j].E })
	for _, x := range out {
		e.jour.add(x)
	}
	e.jour.flush(now)
	e.jour.clean(days, now)
}
