//go:build windows

package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	errNeedAdmin   = fmt.Errorf("Process Watch needs administrator rights for this. Right-click it and choose Run as administrator")
	errGone        = fmt.Errorf("The process has already ended")
	createNoWindow = uint32(0x08000000)
	ntdll          = windows.NewLazySystemDLL("ntdll.dll")
	pQuerySystem   = ntdll.NewProc("NtQuerySystemInformation")
	pSuspend       = ntdll.NewProc("NtSuspendProcess")
	pResume        = ntdll.NewProc("NtResumeProcess")
	kernel32       = windows.NewLazySystemDLL("kernel32.dll")
	pMemStatus     = kernel32.NewProc("GlobalMemoryStatusEx")
	pIsCritical    = kernel32.NewProc("IsProcessCritical")
	pIsHung        = user32.NewProc("IsHungAppWindow")
	pWindowText    = user32.NewProc("GetWindowTextW")
	pGetWindow     = user32.NewProc("GetWindow")
	pFindWindowEx  = user32.NewProc("FindWindowExW")
	pGetWndLong    = user32.NewProc("GetWindowLongPtrW")
	dwmapi         = windows.NewLazySystemDLL("dwmapi.dll")
	pDwmGet        = dwmapi.NewProc("DwmGetWindowAttribute")
	pdh            = windows.NewLazySystemDLL("pdh.dll")
	pPdhOpen       = pdh.NewProc("PdhOpenQueryW")
	pPdhAdd        = pdh.NewProc("PdhAddEnglishCounterW")
	pPdhCollect    = pdh.NewProc("PdhCollectQueryData")
	pPdhArray      = pdh.NewProc("PdhGetFormattedCounterArrayW")
	pPdhClose      = pdh.NewProc("PdhCloseQuery")
)

type winPlatform struct {
	admin    bool
	etw, cmd *etwSession
	quit     chan struct{}

	mu     sync.Mutex
	svcs   map[uint32][]string
	svcAt  time.Time
	drives map[string]string // \Device\HarddiskVolume3 → C:
	events []ProcEvent
	count  uint64
	users  map[string]string // SID → Name
	gpus   map[uint32]Gpu
	gpuOK  bool
	infos  map[string]cachedFile

	buf  []byte // Momentaufnahme, wird wiederverwendet
	core [][3]int64
}

type cachedFile struct {
	stamp string
	info  FileInfo
}

func newWinPlatform() *winPlatform {
	return &winPlatform{admin: windows.GetCurrentProcessToken().IsElevated(), quit: make(chan struct{}), users: map[string]string{}, infos: map[string]cachedFile{}, buf: make([]byte, 1<<20)}
}

func (w *winPlatform) Info() map[string]any {
	host, _ := windows.ComputerName()
	home, _ := os.UserHomeDir()
	return map[string]any{"admin": w.admin, "events": w.etw != nil, "demo": false, "host": host, "home": home, "cores": runtime.NumCPU()}
}

func (w *winPlatform) Start() []string {
	var warn []string
	w.mapDrives()
	enablePrivilege("SeDebugPrivilege")
	if !w.admin {
		warn = append(warn, "Without administrator rights, details of Windows programs and very short-lived processes are missing. Close Process Watch, right-click it and choose Run as administrator.")
	} else {
		var err error
		if w.etw, err = startETW(w, etwName, false); err != nil {
			warn = append(warn, "Very short-lived processes cannot be seen: "+err.Error())
		}
		if w.cmd, err = startETW(w, cmdName, true); err != nil {
			log.Println("Command lines of short-lived processes are missing:", err)
		}
	}
	go w.gpuLoop()
	go func() {
		for {
			select {
			case <-w.quit:
				return
			case <-time.After(20 * time.Second):
				w.mapDrives()
			}
		}
	}()
	return warn
}

func (w *winPlatform) Stop() {
	close(w.quit)
	for _, s := range []*etwSession{w.etw, w.cmd} {
		if s != nil {
			s.stop()
		}
	}
}

func (w *winPlatform) Lost() (n uint64) {
	for _, s := range []*etwSession{w.etw, w.cmd} {
		if s != nil {
			n += s.lost()
		}
	}
	return
}

func (w *winPlatform) Events() []ProcEvent {
	w.mu.Lock()
	defer w.mu.Unlock()
	l := w.events
	w.events = nil
	return l
}

func (w *winPlatform) mapDrives() {
	m := map[string]string{}
	for c := 'A'; c <= 'Z'; c++ {
		d, _ := windows.UTF16PtrFromString(string(c) + ":")
		var b [512]uint16
		if n, _ := windows.QueryDosDevice(d, &b[0], 512); n > 0 {
			if dev := windows.UTF16ToString(b[:]); strings.HasPrefix(dev, `\Device\`) {
				m[dev] = string(c) + ":"
			}
		}
	}
	w.mu.Lock()
	w.drives = m
	w.mu.Unlock()
}

// ---- Momentaufnahme und Auslastung ----

func (w *winPlatform) Snapshot() []Snap {
	for try := 0; try < 6; try++ {
		var need uint32
		r, _, _ := pQuerySystem.Call(5, uintptr(unsafe.Pointer(&w.buf[0])), uintptr(len(w.buf)), uintptr(unsafe.Pointer(&need)))
		if r == 0 {
			n := int(need)
			if n <= 0 || n > len(w.buf) {
				n = len(w.buf)
			}
			return parseSnapshot(w.buf[:n], uint64(uintptr(unsafe.Pointer(&w.buf[0]))))
		}
		if uint32(r) != 0xC0000004 { // zu klein
			log.Printf("Process list: status 0x%x", uint32(r))
			return nil
		}
		w.buf = make([]byte, max(len(w.buf)*2, int(need)+1<<18))
	}
	return nil
}

func (w *winPlatform) Load() SysLoad {
	var l SysLoad
	b := make([]byte, 48*256)
	var need uint32
	if r, _, _ := pQuerySystem.Call(8, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), uintptr(unsafe.Pointer(&need))); r == 0 {
		n := min(int(need), len(b)) / 48
		now := make([][3]int64, n)
		var idle, all int64
		l.Cores = make([]float64, n)
		for i := range now {
			e := b[i*48:]
			now[i] = [3]int64{int64(le.Uint64(e)), int64(le.Uint64(e[8:])), int64(le.Uint64(e[16:]))} // Leerlauf, Kernel mit Leerlauf, Benutzer
			if len(w.core) == n {
				di, da := now[i][0]-w.core[i][0], now[i][1]+now[i][2]-w.core[i][1]-w.core[i][2]
				idle += di
				all += da
				if da > 0 {
					l.Cores[i] = r1(min(100, max(0, 100-float64(di)/float64(da)*100)))
				}
			}
		}
		if all > 0 {
			l.CPU = min(100, max(0, 100-float64(idle)/float64(all)*100))
		}
		w.core = now
	}
	var m struct {
		size, load                                  uint32
		phys, availPhys, page, availPage, virt, avV uint64
		ext                                         uint64
	}
	m.size = uint32(unsafe.Sizeof(m))
	if r, _, _ := pMemStatus.Call(uintptr(unsafe.Pointer(&m))); r != 0 {
		l.MemTotal, l.MemUsed, l.CommitTotal, l.CommitUsed = m.phys, m.phys-m.availPhys, m.page, m.page-m.availPage
	}
	return l
}

// ---- Fenster ----

var (
	winMu    sync.Mutex
	winFound []windows.HWND
	winCB    = windows.NewCallback(func(h windows.HWND, _ uintptr) uintptr { winFound = append(winFound, h); return 1 })
)

func (w *winPlatform) Windows() map[uint32]Window {
	winMu.Lock()
	defer winMu.Unlock()
	winFound = winFound[:0]
	_ = windows.EnumWindows(winCB, nil)
	core, _ := windows.UTF16PtrFromString("Windows.UI.Core.CoreWindow")
	out := map[uint32]Window{}
	for _, h := range winFound {
		if !windows.IsWindowVisible(h) {
			continue
		}
		if o, _, _ := pGetWindow.Call(uintptr(h), 4); o != 0 { // gehört zu einem anderen Fenster
			continue
		}
		ix := -20
		if x, _, _ := pGetWndLong.Call(uintptr(h), uintptr(ix)); x&0x80 != 0 { // Werkzeugfenster
			continue
		}
		var cloaked uint32
		pDwmGet.Call(uintptr(h), 14, uintptr(unsafe.Pointer(&cloaked)), 4)
		if cloaked != 0 {
			continue
		}
		var cls [64]uint16
		_, _ = windows.GetClassName(h, &cls[0], 64)
		c := windows.UTF16ToString(cls[:])
		if c == "Progman" || c == "WorkerW" || c == "Shell_TrayWnd" {
			continue
		}
		var t [300]uint16
		if n, _, _ := pWindowText.Call(uintptr(h), uintptr(unsafe.Pointer(&t[0])), 300); n == 0 {
			continue
		}
		var pid uint32
		_, _ = windows.GetWindowThreadProcessId(h, &pid)
		if c == "ApplicationFrameWindow" { // Store-Apps zeigen sich in einem fremden Rahmen
			if k, _, _ := pFindWindowEx.Call(uintptr(h), 0, uintptr(unsafe.Pointer(core)), 0); k != 0 {
				_, _ = windows.GetWindowThreadProcessId(windows.HWND(k), &pid)
			}
		}
		hung, _, _ := pIsHung.Call(uintptr(h))
		x, ok := out[pid]
		if !ok {
			x.Title = windows.UTF16ToString(t[:])
		}
		x.Hung = x.Hung || hung != 0
		out[pid] = x
	}
	return out
}

// ---- Grafikprozessor ----

func (w *winPlatform) Gpus() (map[uint32]Gpu, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.gpus, w.gpuOK
}

type pdhItem struct {
	name   *uint16
	status uint32
	_      uint32
	value  [8]byte
}

func (w *winPlatform) gpuLoop() {
	defer func() {
		if r := recover(); r != nil {
			log.Println("GPU counters:", r)
		}
	}()
	if pPdhAdd.Find() != nil {
		return
	}
	var q, load, mem uintptr
	if r, _, _ := pPdhOpen.Call(0, 0, uintptr(unsafe.Pointer(&q))); r != 0 {
		return
	}
	defer func() { pPdhClose.Call(q) }()
	c1, _ := windows.UTF16PtrFromString(`\GPU Engine(*)\Utilization Percentage`)
	c2, _ := windows.UTF16PtrFromString(`\GPU Process Memory(*)\Dedicated Usage`)
	r1c, _, _ := pPdhAdd.Call(q, uintptr(unsafe.Pointer(c1)), 0, uintptr(unsafe.Pointer(&load)))
	r2c, _, _ := pPdhAdd.Call(q, uintptr(unsafe.Pointer(c2)), 0, uintptr(unsafe.Pointer(&mem)))
	if r1c != 0 {
		log.Printf("GPU counters are not available (0x%x)", uint32(r1c))
		return
	}
	pPdhCollect.Call(q)
	for {
		select {
		case <-w.quit:
			return
		case <-time.After(2 * time.Second):
		}
		if r, _, _ := pPdhCollect.Call(q); r != 0 {
			continue
		}
		m := map[uint32]Gpu{}
		ok := pdhArray(load, 0x200|0x8000, func(pid uint32, v [8]byte) {
			g := m[pid]
			g.Load = max(g.Load, min(100, *(*float64)(unsafe.Pointer(&v))))
			m[pid] = g
		})
		if r2c == 0 {
			pdhArray(mem, 0x400, func(pid uint32, v [8]byte) {
				g := m[pid]
				g.Mem += max(0, le.Uint64(v[:]))
				m[pid] = g
			})
		}
		w.mu.Lock()
		w.gpus, w.gpuOK = m, ok
		w.mu.Unlock()
	}
}

// pdhArray liest alle Werte eines Zählers. Die Namen beginnen mit „pid_1234_“.
func pdhArray(c, format uintptr, f func(uint32, [8]byte)) bool {
	var size, n uint32
	if r, _, _ := pPdhArray.Call(c, format, uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&n)), 0); uint32(r) != 0x800007D2 || size == 0 {
		return false
	}
	size += 4096
	buf := make([]uint64, size/8+1)
	if r, _, _ := pPdhArray.Call(c, format, uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&buf[0]))); r != 0 || int(n)*24 > len(buf)*8 {
		return false
	}
	for _, x := range unsafe.Slice((*pdhItem)(unsafe.Pointer(&buf[0])), n) {
		if x.status > 1 || x.name == nil {
			continue
		}
		s, ok := strings.CutPrefix(windows.UTF16PtrToString(x.name), "pid_")
		if !ok {
			continue
		}
		s, _, _ = strings.Cut(s, "_")
		if pid, err := strconv.ParseUint(s, 10, 32); err == nil {
			f(uint32(pid), x.value)
		}
	}
	runtime.KeepAlive(buf)
	return true
}

// ---- Einzelne Prozesse ----

func (w *winPlatform) userName(sid *windows.SID) string {
	if !sid.IsValid() {
		return ""
	}
	k := sid.String()
	w.mu.Lock()
	n, ok := w.users[k]
	w.mu.Unlock()
	if ok {
		return n
	}
	n, _, _, err := sid.LookupAccount("")
	if err != nil {
		n = ""
	}
	w.mu.Lock()
	w.users[k] = n
	w.mu.Unlock()
	return n
}

// open öffnet genau den Prozess, der zur Startzeit passt.
func open(pid uint32, start int64, access uint32) (windows.Handle, error) {
	h, err := windows.OpenProcess(access|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		if err == windows.ERROR_INVALID_PARAMETER {
			return 0, errGone
		}
		return 0, fmt.Errorf("Windows does not allow access to this process (%v)", err)
	}
	var c, x, k, u windows.Filetime
	if windows.GetProcessTimes(h, &c, &x, &k, &u) != nil || abs(int64(c.HighDateTime)<<32|int64(c.LowDateTime)-start) > 1e4 {
		_ = windows.CloseHandle(h)
		return 0, errGone
	}
	return h, nil
}

func (w *winPlatform) Meta(pid uint32, start int64) Meta {
	var m Meta
	if pid <= 4 {
		return m
	}
	h, err := open(pid, start, 0)
	if err != nil {
		if err != errGone {
			m.Path = w.imagePath(pid)
		}
		return m
	}
	defer windows.CloseHandle(h)
	b := make([]uint16, 4096)
	n := uint32(len(b))
	if windows.QueryFullProcessImageName(h, 0, &b[0], &n) == nil {
		m.Path = windows.UTF16ToString(b[:n])
	}
	raw := make([]byte, 70000)
	var got uint32
	if windows.NtQueryInformationProcess(h, 60, unsafe.Pointer(&raw[0]), uint32(len(raw)), &got) == nil && got > 16 {
		m.Cmd = strings.TrimSpace(wstr(raw[16:min(int(got), 16+int(le.Uint16(raw)))]))
	}
	var t windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &t) == nil {
		if u, err := t.GetTokenUser(); err == nil {
			m.User = w.userName(u.User.Sid)
		}
		m.Elevated = t.IsElevated()
		_ = t.Close()
	}
	if strings.EqualFold(baseName(dirName(m.Path)), "system32") && strings.EqualFold(baseName(m.Path), "svchost.exe") || w.isService(pid) {
		m.Services = w.services(pid)
	}
	return m
}

func (w *winPlatform) isService(pid uint32) bool {
	w.services(0)
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.svcs[pid] != nil
}

// imagePath fragt den Kernel, wenn sich ein Prozess nicht öffnen lässt.
func (w *winPlatform) imagePath(pid uint32) string {
	b := make([]uint16, 2048)
	q := struct {
		pid      uintptr
		len, max uint16
		_        uint32
		buf      *uint16
	}{pid: uintptr(pid), max: 4096, buf: &b[0]}
	if r, _, _ := pQuerySystem.Call(88, uintptr(unsafe.Pointer(&q)), unsafe.Sizeof(q), 0); r != 0 || q.len == 0 {
		return ""
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return dosPath(windows.UTF16ToString(b[:min(int(q.len)/2, len(b))]), w.drives)
}

func (w *winPlatform) Modules(pid uint32, start int64) ([]string, error) {
	h, err := open(pid, start, windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	mods := make([]windows.Handle, 2048)
	var need uint32
	if err := windows.EnumProcessModulesEx(h, &mods[0], uint32(len(mods)*8), &need, 3); err != nil {
		return nil, fmt.Errorf("Windows does not list the libraries of this process (%v)", err)
	}
	var out []string
	b := make([]uint16, 2048)
	for _, m := range mods[:min(int(need)/8, len(mods))] {
		if windows.GetModuleFileNameEx(h, m, &b[0], uint32(len(b))) == nil {
			out = append(out, windows.UTF16ToString(b))
		}
	}
	return out, nil
}

func (w *winPlatform) Kill(pid uint32, start int64) error {
	h, err := open(pid, start, windows.PROCESS_TERMINATE)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	var crit int32
	if pIsCritical.Find() == nil {
		pIsCritical.Call(uintptr(h), uintptr(unsafe.Pointer(&crit)))
	}
	if crit != 0 {
		return fmt.Errorf("Windows would crash without this process")
	}
	if err := windows.TerminateProcess(h, 1); err != nil {
		return fmt.Errorf("The process cannot be ended (%v)", err)
	}
	return nil
}

func (w *winPlatform) Suspend(pid uint32, start int64, on bool) error {
	h, err := open(pid, start, windows.PROCESS_SUSPEND_RESUME)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	f := pResume
	if on {
		f = pSuspend
	}
	if r, _, _ := f.Call(uintptr(h)); r != 0 {
		return fmt.Errorf("Windows refused the request (0x%x)", uint32(r))
	}
	return nil
}

func (w *winPlatform) Priority(pid uint32, start int64, level string) error {
	c, ok := map[string]uint32{"low": 0x40, "below": 0x4000, "normal": 0x20, "above": 0x8000, "high": 0x80}[level]
	if !ok {
		return fmt.Errorf("Unknown priority")
	}
	h, err := open(pid, start, windows.PROCESS_SET_INFORMATION)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if err := windows.SetPriorityClass(h, c); err != nil {
		return fmt.Errorf("Windows refused the request (%v)", err)
	}
	return nil
}

// ---- Was mit Windows startet ----

const (
	runKey  = `Software\Microsoft\Windows\CurrentVersion\Run`
	runKey6 = `Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`
	okKey   = `Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\`
)

type bootPlace struct {
	id    string
	root  registry.Key
	key   string // leer: Ordner
	dir   string
	ok    string // Schalter, den auch der Task-Manager benutzt
	where string
}

func bootPlaces() []bootPlace {
	return []bootPlace{
		{"cu", registry.CURRENT_USER, runKey, "", "Run", "your account"},
		{"lm", registry.LOCAL_MACHINE, runKey, "", "Run", "all users"},
		{"lm32", registry.LOCAL_MACHINE, runKey6, "", "Run32", "all users"},
		{"uf", registry.CURRENT_USER, "", filepath.Join(os.Getenv("APPDATA"), `Microsoft\Windows\Start Menu\Programs\Startup`), "StartupFolder", "your startup folder"},
		{"cf", registry.LOCAL_MACHINE, "", filepath.Join(os.Getenv("ProgramData"), `Microsoft\Windows\Start Menu\Programs\Startup`), "StartupFolder", "the startup folder for all users"},
	}
}

func (w *winPlatform) StartEntries() []StartEntry {
	out := []StartEntry{}
	for _, p := range bootPlaces() {
		off := map[string]bool{}
		if k, err := registry.OpenKey(p.root, okKey+p.ok, registry.QUERY_VALUE); err == nil {
			names, _ := k.ReadValueNames(0)
			for _, n := range names {
				if b, _, err := k.GetBinaryValue(n); err == nil && len(b) > 0 && b[0]&1 == 1 {
					off[strings.ToLower(n)] = true
				}
			}
			_ = k.Close()
		}
		add := func(name, cmd, path string) {
			fi := w.cached(path)
			show := strings.TrimSuffix(name, filepath.Ext(name))
			if p.key != "" {
				show = name
			}
			if fi.Desc != "" {
				show = fi.Desc
			}
			out = append(out, StartEntry{ID: p.id + "|" + name, Name: show, Cmd: cmd, Path: path, Where: p.where, On: !off[strings.ToLower(name)], Signed: fi.Signed, Pub: fi.Company})
		}
		if p.key != "" {
			k, err := registry.OpenKey(p.root, p.key, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			names, _ := k.ReadValueNames(0)
			for _, n := range names {
				v, _, err := k.GetStringValue(n)
				if err != nil || v == "" {
					continue
				}
				if x, err := registry.ExpandString(v); err == nil {
					v = x
				}
				add(n, v, cmdPath(v))
			}
			_ = k.Close()
			continue
		}
		l, _ := os.ReadDir(p.dir)
		for _, f := range l {
			if f.IsDir() || strings.EqualFold(f.Name(), "desktop.ini") {
				continue
			}
			full := filepath.Join(p.dir, f.Name())
			target := full
			if strings.EqualFold(filepath.Ext(full), ".lnk") {
				if b, err := os.ReadFile(full); err == nil {
					if t := lnkTarget(b); t != "" {
						target = t
					}
				}
			}
			add(f.Name(), target, target)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}

// cmdPath trennt den Programmpfad von den Argumenten, auch ohne Anführungszeichen.
func cmdPath(c string) string {
	c = strings.TrimSpace(c)
	if strings.HasPrefix(c, `"`) {
		return splitCmd(c)[0]
	}
	parts := strings.Split(c, " ")
	for i := range parts {
		p := strings.Join(parts[:i+1], " ")
		for _, x := range []string{p, p + ".exe"} {
			if fi, err := os.Stat(x); err == nil && !fi.IsDir() {
				return x
			}
		}
	}
	return parts[0]
}

func (w *winPlatform) cached(path string) FileInfo {
	st, err := os.Stat(path)
	if err != nil {
		return FileInfo{}
	}
	stamp := fmt.Sprint(st.Size(), st.ModTime().UnixNano())
	w.mu.Lock()
	c, ok := w.infos[path]
	w.mu.Unlock()
	if ok && c.stamp == stamp {
		return c.info
	}
	fi := FileInfo{Signed: signature(path)}
	fi.Desc, fi.Company = versionInfo(path)
	w.mu.Lock()
	w.infos[path] = cachedFile{stamp, fi}
	w.mu.Unlock()
	return fi
}

func (w *winPlatform) SetStartEntry(id string, on bool) error {
	where, name, _ := strings.Cut(id, "|")
	for _, p := range bootPlaces() {
		if p.id != where || name == "" {
			continue
		}
		k, _, err := registry.CreateKey(p.root, okKey+p.ok, registry.SET_VALUE)
		if err != nil {
			if !w.admin {
				return errNeedAdmin
			}
			return fmt.Errorf("Windows refused the change (%v)", err)
		}
		defer k.Close()
		b := make([]byte, 12)
		b[0] = 2
		if !on {
			b[0] = 3
			le.PutUint64(b[4:], uint64(toFt(time.Now())))
		}
		if err := k.SetBinaryValue(name, b); err != nil {
			return fmt.Errorf("Windows refused the change (%v)", err)
		}
		return nil
	}
	return fmt.Errorf("This entry no longer exists")
}
