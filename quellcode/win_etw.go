//go:build windows

package main

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Echtzeit-Ereignisse aus Windows (ETW). Zwei getrennte Sitzungen: Starts und
// Enden mit Pfad und Rückgabewert, dazu die Befehlszeilen aus dem Kernel.
// Fällt die zweite aus, fehlen nur Befehlszeilen sehr kurzlebiger Prozesse.

var (
	advapi        = windows.NewLazySystemDLL("advapi32.dll")
	pStartTrace   = advapi.NewProc("StartTraceW")
	pControlTrace = advapi.NewProc("ControlTraceW")
	pEnableTrace  = advapi.NewProc("EnableTraceEx2")
	pOpenTrace    = advapi.NewProc("OpenTraceW")
	pProcessTrace = advapi.NewProc("ProcessTrace")
	pCloseTrace   = advapi.NewProc("CloseTrace")

	guidKernelProc = windows.GUID{Data1: 0x22FB2CD6, Data2: 0x0E7B, Data3: 0x422B, Data4: [8]byte{0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16}}
	guidClassic    = windows.GUID{Data1: 0x3D6FA8D0, Data2: 0xFE05, Data3: 0x11D0, Data4: [8]byte{0x9D, 0xDA, 0x00, 0xC0, 0x4F, 0xD7, 0xBA, 0x7C}}
	guidSession    = windows.GUID{Data1: 0x5B7E21C4, Data2: 0x38A6, Data3: 0x4D0F, Data4: [8]byte{0x9C, 0x41, 0x7A, 0x12, 0xE6, 0x3D, 0x58, 0xB0}}
)

const (
	etwName = "ProcessWatch-Monitor"
	cmdName = "ProcessWatch-Commands"
)

type traceProps struct {
	// WNODE_HEADER
	BufferSize        uint32
	ProviderID        uint32
	HistoricalContext uint64
	TimeStamp         int64
	Guid              windows.GUID
	ClientContext     uint32
	Flags             uint32
	// EVENT_TRACE_PROPERTIES
	BufSizeKB           uint32
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadID      uintptr
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
	name                [128]uint16
}

type traceLogfile struct { // EVENT_TRACE_LOGFILEW, 448 Byte auf x64
	LogFileName         *uint16
	LoggerName          *uint16
	CurrentTime         int64
	BuffersRead         uint32
	ProcessTraceMode    uint32
	currentEvent        [88]byte
	logfileHeader       [280]byte
	BufferCallback      uintptr
	BufferSize          uint32
	Filled              uint32
	EventsLost          uint32
	_                   uint32
	EventRecordCallback uintptr
	IsKernelTrace       uint32
	_                   uint32
	Context             uintptr
}

type eventRecord struct {
	Size, HeaderType, Flags, Property uint16
	ThreadID, ProcessID               uint32
	TimeStamp                         int64
	ProviderID                        windows.GUID
	ID                                uint16
	Version, Channel, Level, Opcode   uint8
	Task                              uint16
	Keyword                           uint64
	Time                              uint64
	ActivityID                        windows.GUID
	BufferContext                     uint32
	ExtendedCount                     uint16
	UserLen                           uint16
	Extended                          uintptr
	UserData                          unsafe.Pointer
	UserContext                       uintptr
}

type etwSession struct {
	name          string
	handle, trace uint64
}

func newProps() *traceProps {
	p := &traceProps{Flags: 0x00020000 /* WNODE_FLAG_TRACED_GUID */, ClientContext: 1, BufSizeKB: 64, MinimumBuffers: 16, MaximumBuffers: 64, LogFileMode: 0x100 /* REAL_TIME */, FlushTimer: 1}
	p.BufferSize = uint32(unsafe.Sizeof(*p))
	p.LoggerNameOffset = uint32(unsafe.Offsetof(p.name))
	return p
}

// startETW öffnet eine Sitzung. kernel: ältere Kernel-Ereignisse mit Befehlszeile.
func startETW(w *winPlatform, title string, kernel bool) (*etwSession, error) {
	name, _ := windows.UTF16PtrFromString(title)
	// Rest einer abgestürzten Sitzung aufräumen
	pControlTrace.Call(0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(newProps())), 1)
	s := &etwSession{name: title}
	p := newProps()
	if kernel {
		p.Guid = guidSession
		p.LogFileMode |= 0x02000000 // EVENT_TRACE_SYSTEM_LOGGER_MODE
		p.EnableFlags = 1           // EVENT_TRACE_FLAG_PROCESS
	}
	if r, _, _ := pStartTrace.Call(uintptr(unsafe.Pointer(&s.handle)), uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(p))); r != 0 {
		return nil, fmt.Errorf("Windows event tracing did not start (%v)", windows.Errno(r))
	}
	if !kernel {
		if r, _, _ := pEnableTrace.Call(uintptr(s.handle), uintptr(unsafe.Pointer(&guidKernelProc)), 1, 4, 0x10, 0, 0, 0); r != 0 {
			s.stop()
			return nil, fmt.Errorf("process events are not available (%v)", windows.Errno(r))
		}
	}

	lf := &traceLogfile{LoggerName: name, ProcessTraceMode: 0x100 | 0x10000000}
	lf.EventRecordCallback = windows.NewCallback(func(r *eventRecord) uintptr {
		w.onEvent(r)
		return 0
	})
	h, _, e := pOpenTrace.Call(uintptr(unsafe.Pointer(lf)))
	if h == ^uintptr(0) {
		s.stop()
		return nil, fmt.Errorf("events cannot be read (%v)", e)
	}
	s.trace = uint64(h)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		hs := [1]uint64{s.trace}
		pProcessTrace.Call(uintptr(unsafe.Pointer(&hs[0])), 1, 0, 0) // blockiert bis zum Ende
		runtime.KeepAlive(lf)
	}()
	return s, nil
}

func (s *etwSession) stop() {
	name, _ := windows.UTF16PtrFromString(s.name)
	pControlTrace.Call(uintptr(s.handle), uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(newProps())), 1)
	if s.trace != 0 {
		pCloseTrace.Call(uintptr(s.trace))
	}
}

// lost fragt, wie viele Ereignisse Windows verworfen hat, weil zu viel los war.
func (s *etwSession) lost() uint64 {
	name, _ := windows.UTF16PtrFromString(s.name)
	p := newProps()
	if r, _, _ := pControlTrace.Call(uintptr(s.handle), uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(p)), 0); r != 0 {
		return 0
	}
	return uint64(p.EventsLost) + uint64(p.RealTimeBuffersLost)
}

func (w *winPlatform) onEvent(r *eventRecord) {
	if r.UserData == nil || r.UserLen == 0 {
		return
	}
	d := unsafe.Slice((*byte)(r.UserData), int(r.UserLen))
	var e ProcEvent
	ok := false
	switch r.ProviderID {
	case guidKernelProc:
		e, ok = parseProcEvent(r.ID, r.Version, r.TimeStamp, d)
		if ok && e.Kind == evStop && e.Time == 0 {
			e.Time = r.TimeStamp
		}
	case guidClassic:
		var sid []byte
		e, sid, ok = parseClassic(r.Opcode, r.Version, r.TimeStamp, d)
		if ok && len(sid) >= 8 {
			sid = append([]byte(nil), sid...)
			e.User = w.userName((*windows.SID)(unsafe.Pointer(&sid[0])))
		}
	}
	if !ok {
		return
	}
	w.mu.Lock()
	if e.Path != "" {
		e.Path = dosPath(e.Path, w.drives)
	}
	w.count++
	if len(w.events) < 50000 {
		w.events = append(w.events, e)
	}
	w.mu.Unlock()
}
