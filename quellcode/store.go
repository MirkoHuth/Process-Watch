package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Settings struct {
	Theme       string `json:"theme"`  // auto, hell, dunkel
	Notify      string `json:"notify"` // aus, wichtig, alles
	Tray        bool   `json:"tray"`
	Quiet       bool   `json:"quiet"` // Windows-Eigenbetrieb in Live ausblenden
	AlertNewApp bool   `json:"alertNewApp"`
	Commands    bool   `json:"commands"` // verdächtige Befehle melden
	Crashes     bool   `json:"crashes"`
	Leaks       bool   `json:"leaks"`
	Boot        bool   `json:"boot"` // neue Autostart-Einträge melden
	CPUPct      int    `json:"cpuPct"`
	CPUMin      int    `json:"cpuMin"`
	MemPct      int    `json:"memPct"`
	ListMin     int    `json:"listMin"`
	Journal     bool   `json:"journal"`
	JournalCmd  bool   `json:"journalCmd"`
	JournalDays int    `json:"journalDays"`
	KeepDays    int    `json:"keepDays"`
}

type AppMem struct {
	First   int64  `json:"first"`
	Last    int64  `json:"last,omitempty"`
	Name    string `json:"name"`
	Path    string `json:"path"`
	Trusted bool   `json:"trusted,omitempty"`
	Allowed bool   `json:"allowed,omitempty"` // vom Startwächter durchgelassen
	Held    bool   `json:"held,omitempty"`    // schon einmal angehalten, noch nicht erlaubt
}

type Alert struct {
	ID     int64  `json:"id"`
	Time   int64  `json:"time"`
	Last   int64  `json:"last"`
	Count  int    `json:"count"`
	Sev    int    `json:"sev"` // 0 Info, 1 Hinweis, 2 Warnung, 3 Kritisch
	Kind   string `json:"kind"`
	Title  string `json:"title"`
	Text   string `json:"text"`
	Advice string `json:"advice"`
	App    string `json:"app"`
	Key    string `json:"path"`
	File   string `json:"file"`
	Cmd    string `json:"cmd,omitempty"`
	UID    string `json:"uid,omitempty"`
	Read   bool   `json:"read"`
	Dedup  string `json:"dedup"`
}

// Use summiert je Stunde: Rechenzeit in ms, Speicher in MB mal Sekunden,
// Sekunden, in denen das Programm lief.
type Use [3]uint64

// LoadSum: Summe der Auslastung in Prozent für CPU und Speicher, Zahl der Messungen.
type LoadSum [3]float64

type HeldProc struct {
	UID    string `json:"uid"`
	Key    string `json:"key"`
	Name   string `json:"name"`
	Path   string `json:"path"`
	Cmd    string `json:"cmd"`
	Parent string `json:"parent"`
	Time   int64  `json:"time"`
	State  string `json:"state"` // held, allowed, ended, gone, failed
}

type State struct {
	Version    int                       `json:"version"`
	Born       int64                     `json:"born"`
	Settings   Settings                  `json:"settings"`
	Apps       map[string]*AppMem        `json:"apps"`
	Alerts     []*Alert                  `json:"alerts"`
	Hours      map[int64]map[string]*Use `json:"hours"` // Unix-Stunde → Programm
	Load       map[int64]*LoadSum        `json:"load"`  // Unix-Stunde → Auslastung
	Rules      []*Rule                   `json:"rules"`
	Paused     map[string]string         `json:"paused"` // angehaltene Prozesse → Programmpfad
	Guard      bool                      `json:"guard"`
	GuardSince int64                     `json:"guardSince"`
	Folders    []string                  `json:"folders"` // vom Startwächter ausgenommen
	Held       []*HeldProc               `json:"held"`
	Boot       map[string]string         `json:"boot"` // bekannte Autostart-Einträge
	NextID     int64                     `json:"nextId"`
}

type Store struct {
	dir string
	mu  sync.Mutex
}

func (s *Store) path() string { return filepath.Join(s.dir, "state.json") }

func (s *Store) Load() *State {
	st := &State{}
	b, err := os.ReadFile(s.path())
	if err == nil && json.Unmarshal(b, st) != nil {
		// Beschädigte Datei nicht überschreiben, sondern zur Seite legen
		_ = os.Rename(s.path(), s.path()+".defekt-"+time.Now().Format("20060102-150405"))
		st = &State{}
	}
	if st.Version == 0 {
		st.Version = 1
		st.Born = time.Now().Unix()
		st.Settings = Settings{Theme: "auto", Notify: "wichtig", Tray: true, Quiet: true, AlertNewApp: true, Commands: true, Crashes: true, Leaks: true, Boot: true,
			CPUPct: 80, CPUMin: 10, MemPct: 93, ListMin: 10, Journal: true, JournalCmd: true, JournalDays: 30, KeepDays: 31}
	}
	if st.Apps == nil {
		st.Apps = map[string]*AppMem{}
	}
	if st.Hours == nil {
		st.Hours = map[int64]map[string]*Use{}
	}
	if st.Load == nil {
		st.Load = map[int64]*LoadSum{}
	}
	if st.Paused == nil {
		st.Paused = map[string]string{}
	}
	return st
}

func (s *Store) Save(b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = os.MkdirAll(s.dir, 0o755)
	tmp := s.path() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path())
}
