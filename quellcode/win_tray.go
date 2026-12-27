//go:build windows

package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	pNotifyIcon    = shell32.NewProc("Shell_NotifyIconW")
	pSetWndLong    = user32.NewProc("SetWindowLongPtrW")
	pCallWndProc   = user32.NewProc("CallWindowProcW")
	pShowWindow    = user32.NewProc("ShowWindow")
	pSetForeground = user32.NewProc("SetForegroundWindow")
	pIsVisible     = user32.NewProc("IsWindowVisible")
	pIsIconic      = user32.NewProc("IsIconic")
	pCreateMenu    = user32.NewProc("CreatePopupMenu")
	pAppendMenu    = user32.NewProc("AppendMenuW")
	pTrackMenu     = user32.NewProc("TrackPopupMenu")
	pDestroyMenu   = user32.NewProc("DestroyMenu")
	pCursorPos     = user32.NewProc("GetCursorPos")
	pLoadImage     = user32.NewProc("LoadImageW")
	pPostMessage   = user32.NewProc("PostMessageW")
	pFindWindow    = user32.NewProc("FindWindowW")
	pSetWindowPos  = user32.NewProc("SetWindowPos")
	pSysParams     = user32.NewProc("SystemParametersInfoW")
	pDpiForSystem  = user32.NewProc("GetDpiForSystem")
	pRegisterMsg   = user32.NewProc("RegisterWindowMessageW")
)

const (
	wmClose     = 0x0010
	wmEndSess   = 0x0016
	wmTray      = 0x8000 + 11
	wmShowMe    = 0x8000 + 12
	windowTitle = "Process Watch"
)

type notifyData struct { // NOTIFYICONDATAW
	Size            uint32
	Wnd             uintptr
	ID              uint32
	Flags           uint32
	CallbackMessage uint32
	Icon            uintptr
	Tip             [128]uint16
	State           uint32
	StateMask       uint32
	Info            [256]uint16
	Version         uint32
	InfoTitle       [64]uint16
	InfoFlags       uint32
	Guid            windows.GUID
	BalloonIcon     uintptr
}

type tray struct {
	hwnd, icon, prev uintptr
	taskbar          uint32
	OnQuit           func()
	OnEnd            func()
	OnShow           func()
	OnBalloon        func()
	OnLock           func()
	Locked           func() bool
	HideOnClose      func() bool
	tip              string
}

func setU16(dst []uint16, s string) {
	u, err := windows.UTF16FromString(s)
	if err != nil {
		return
	}
	if len(u) > len(dst) {
		u = u[:len(dst)]
	}
	copy(dst, u)
	dst[len(dst)-1] = 0
}

func (t *tray) data() *notifyData {
	n := &notifyData{Wnd: t.hwnd, ID: 1}
	n.Size = uint32(unsafe.Sizeof(*n))
	return n
}

func (t *tray) add() {
	n := t.data()
	n.Flags = 1 | 2 | 4 // Nachricht, Symbol, Text
	n.CallbackMessage, n.Icon = wmTray, t.icon
	setU16(n.Tip[:], t.tip)
	pNotifyIcon.Call(0, uintptr(unsafe.Pointer(n)))
}

func (t *tray) remove() { pNotifyIcon.Call(2, uintptr(unsafe.Pointer(t.data()))) }

func (t *tray) setTip(s string) {
	if s == t.tip {
		return
	}
	t.tip = s
	n := t.data()
	n.Flags = 4
	setU16(n.Tip[:], s)
	pNotifyIcon.Call(1, uintptr(unsafe.Pointer(n)))
}

func (t *tray) balloon(title, text string, sev int) {
	n := t.data()
	n.Flags = 0x10
	setU16(n.InfoTitle[:], title)
	setU16(n.Info[:], text)
	n.InfoFlags = 1
	if sev == 2 {
		n.InfoFlags = 2
	} else if sev >= 3 {
		n.InfoFlags = 3
	}
	pNotifyIcon.Call(1, uintptr(unsafe.Pointer(n)))
}

func (t *tray) visible() bool {
	v, _, _ := pIsVisible.Call(t.hwnd)
	i, _, _ := pIsIconic.Call(t.hwnd)
	return v != 0 && i == 0
}

func (t *tray) show() {
	if i, _, _ := pIsIconic.Call(t.hwnd); i != 0 {
		pShowWindow.Call(t.hwnd, 9)
	} else {
		pShowWindow.Call(t.hwnd, 5)
	}
	pSetForeground.Call(t.hwnd)
	if t.OnShow != nil {
		t.OnShow()
	}
}

func (t *tray) menu() {
	m, _, _ := pCreateMenu.Call()
	add := func(id uintptr, s string) {
		p, _ := windows.UTF16PtrFromString(s)
		pAppendMenu.Call(m, 0, id, uintptr(unsafe.Pointer(p)))
	}
	add(1, "Open Process Watch")
	if t.Locked() {
		add(2, "Turn off launch guard")
	} else {
		add(2, "Turn on launch guard")
	}
	pAppendMenu.Call(m, 0x800, 0, 0)
	add(3, "Exit")
	var pt struct{ x, y int32 }
	pCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	pSetForeground.Call(t.hwnd)
	id, _, _ := pTrackMenu.Call(m, 0x100|0x2, uintptr(pt.x), uintptr(pt.y), 0, t.hwnd, 0) // Rückgabe der ID
	pDestroyMenu.Call(m)
	switch id {
	case 1:
		t.show()
	case 2:
		t.OnLock()
	case 3:
		t.OnQuit()
	}
}

// attach hängt sich vor die Fensterprozedur der WebView-Bibliothek.
func (t *tray) attach(hwnd uintptr) {
	t.hwnd = hwnd
	var mod windows.Handle
	_ = windows.GetModuleHandleEx(0, nil, &mod)
	t.icon, _, _ = pLoadImage.Call(uintptr(mod), 1, 1, 16, 16, 0)
	if t.icon == 0 {
		t.icon, _, _ = pLoadImage.Call(0, 32512, 1, 0, 0, 0x8000|0x40)
	}
	name, _ := windows.UTF16PtrFromString("TaskbarCreated")
	r, _, _ := pRegisterMsg.Call(uintptr(unsafe.Pointer(name)))
	t.taskbar = uint32(r)
	cb := windows.NewCallback(func(h, msg, wp, lp uintptr) uintptr {
		switch uint32(msg) {
		case wmClose:
			if t.HideOnClose() {
				pShowWindow.Call(h, 0)
				return 0
			}
			t.OnQuit()
			return 0
		case wmEndSess:
			if wp != 0 {
				t.OnEnd()
			}
		case wmShowMe:
			t.show()
			return 0
		case wmTray:
			switch lp & 0xffff {
			case 0x0202, 0x0203: // Linksklick
				t.show()
			case 0x0205:
				t.menu()
			case 0x0405: // Klick auf Hinweis
				t.show()
				if t.OnBalloon != nil {
					t.OnBalloon()
				}
			}
			return 0
		case t.taskbar:
			if t.taskbar != 0 {
				t.add()
			}
		}
		r, _, _ := pCallWndProc.Call(t.prev, h, msg, wp, lp)
		return r
	})
	idx := -4
	t.prev, _, _ = pSetWndLong.Call(hwnd, uintptr(idx), cb)
	t.add()
}
