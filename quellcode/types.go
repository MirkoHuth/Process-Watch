package main

// Snap ist ein Prozess in der Momentaufnahme, die Windows je Takt liefert.
type Snap struct {
	PID, PPID uint32
	Start     int64 // Erstellungszeit, 100-ns-Schritte seit 1601
	Name      string
	CPU       uint64 // verbrauchte Rechenzeit, 100 ns
	Mem       uint64 // privater Arbeitsspeicher, wie im Task-Manager
	Commit    uint64
	RB, WB    uint64 // gelesen und geschrieben seit dem Start
	Threads   uint32
	Handles   uint32
	Session   uint32
	Frozen    bool // alle Threads angehalten
}

// Meta sind die Angaben, die sich während der Laufzeit nicht ändern.
type Meta struct {
	Path     string
	Cmd      string
	User     string
	Elevated bool
	Services []string
}

const (
	evStart = 1
	evStop  = 2
	evCmd   = 3 // Befehlszeile aus der zweiten Ereignisquelle
)

// ProcEvent meldet Starts und Enden, auch von Prozessen, die zwischen zwei
// Momentaufnahmen schon wieder verschwunden sind.
type ProcEvent struct {
	Kind      int
	PID, PPID uint32
	Start     int64 // wie in Snap
	Time      int64 // Zeitpunkt des Ereignisses, gleiche Einheit
	Path      string
	Cmd       string
	User      string
	Exit      uint32
}

type Window struct {
	Title string
	Hung  bool
}

type Gpu struct {
	Load float64 // Prozent der am stärksten benutzten Einheit
	Mem  uint64
}

type SysLoad struct {
	CPU         float64   `json:"cpu"` // Prozent
	Cores       []float64 `json:"cores"`
	MemUsed     uint64    `json:"memUsed"`
	MemTotal    uint64    `json:"memTotal"`
	CommitUsed  uint64    `json:"commitUsed"`
	CommitTotal uint64    `json:"commitTotal"`
}

type FileInfo struct {
	Desc, Company, Icon string
	Signed              int // 0 ungeprüft, 1 gültig, 2 keine Signatur, 3 ungültig
}

// StartEntry: etwas, das Windows bei der Anmeldung von selbst startet.
type StartEntry struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Cmd    string `json:"cmd"`
	Path   string `json:"path"`
	Where  string `json:"where"`
	On     bool   `json:"on"`
	Signed int    `json:"signed"`
	Pub    string `json:"pub"`
}

// Platform kapselt alles, was vom Betriebssystem kommt. Es gibt eine
// Windows-Umsetzung und eine Simulation (Demo-Modus, Tests).
type Platform interface {
	Info() map[string]any
	Start() (warnings []string)
	Stop()
	Snapshot() []Snap
	Load() SysLoad
	Events() []ProcEvent // seit dem letzten Aufruf
	Lost() uint64
	Windows() map[uint32]Window
	Gpus() (map[uint32]Gpu, bool)
	Meta(pid uint32, start int64) Meta
	File(path string) FileInfo
	Modules(pid uint32, start int64) ([]string, error)
	// start stellt sicher, dass eine wiederverwendete Nummer nie trifft
	Kill(pid uint32, start int64) error
	Suspend(pid uint32, start int64, on bool) error
	Priority(pid uint32, start int64, level string) error
	OpenPath(path string) error
	StartEntries() []StartEntry
	SetStartEntry(id string, on bool) error
	Autostart() bool
	SetAutostart(on bool) error
}
