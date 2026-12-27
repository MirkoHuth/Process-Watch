//go:build windows

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"image"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

func hidden(name string, args ...string) *exec.Cmd {
	c := exec.Command(filepath.Join(sysDir(), name), args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	return c
}

func sysDir() string {
	d, err := windows.GetSystemDirectory()
	if err != nil {
		return `C:\Windows\System32`
	}
	return d
}

func (w *winPlatform) services(pid uint32) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if time.Since(w.svcAt) > 15*time.Second || w.svcs[pid] == nil && time.Since(w.svcAt) > 2*time.Second {
		w.svcAt = time.Now()
		m := map[uint32][]string{}
		scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_ENUMERATE_SERVICE)
		if err == nil {
			var need, n uint32
			_ = windows.EnumServicesStatusEx(scm, 0, windows.SERVICE_WIN32, windows.SERVICE_ACTIVE, nil, 0, &need, &n, nil, nil)
			if need > 0 {
				buf := make([]byte, need+8192)
				if windows.EnumServicesStatusEx(scm, 0, windows.SERVICE_WIN32, windows.SERVICE_ACTIVE, &buf[0], uint32(len(buf)), &need, &n, nil, nil) == nil && n > 0 {
					for _, s := range unsafe.Slice((*windows.ENUM_SERVICE_STATUS_PROCESS)(unsafe.Pointer(&buf[0])), n) {
						p := s.ServiceStatusProcess.ProcessId
						n := windows.UTF16PtrToString(s.DisplayName)
						if n == "" {
							n = windows.UTF16PtrToString(s.ServiceName)
						}
						m[p] = append(m[p], n)
					}
				}
			}
			_ = windows.CloseServiceHandle(scm)
			w.svcs = m
		}
	}
	return w.svcs[pid]
}

func (w *winPlatform) OpenPath(p string) error {
	if strings.ContainsAny(p, "\"") {
		return fmt.Errorf("Invalid path")
	}
	fi, err := os.Stat(p)
	if err != nil {
		return fmt.Errorf("The file no longer exists: %s", p)
	}
	win, _ := windows.GetWindowsDirectory()
	c := exec.Command(filepath.Join(win, "explorer.exe"))
	arg := `"` + p + `"`
	if !fi.IsDir() {
		arg = `/select,"` + p + `"`
	}
	c.SysProcAttr = &syscall.SysProcAttr{CmdLine: `explorer.exe ` + arg}
	return c.Start()
}

// ---- Datei-Infos: Beschreibung, Signatur, Symbol ----

func (w *winPlatform) File(path string) FileInfo {
	fi := FileInfo{}
	fi.Desc, fi.Company = versionInfo(path)
	fi.Signed = signature(path)
	fi.Icon = fileIcon(path)
	return fi
}

func versionInfo(path string) (desc, company string) {
	n, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil || n == 0 {
		return
	}
	buf := make([]byte, n)
	if windows.GetFileVersionInfo(path, 0, n, unsafe.Pointer(&buf[0])) != nil {
		return
	}
	var tr *[2]uint16
	var l uint32
	langs := []string{"040904b0", "040704b0", "040904e4", "000004b0"}
	if windows.VerQueryValue(unsafe.Pointer(&buf[0]), `\VarFileInfo\Translation`, unsafe.Pointer(&tr), &l) == nil && l >= 4 {
		langs = append([]string{fmt.Sprintf("%04x%04x", tr[0], tr[1])}, langs...)
	}
	get := func(k string) string {
		for _, x := range langs {
			var p *uint16
			if windows.VerQueryValue(unsafe.Pointer(&buf[0]), `\StringFileInfo\`+x+`\`+k, unsafe.Pointer(&p), &l) == nil && l > 0 && p != nil {
				if s := strings.TrimSpace(windows.UTF16PtrToString(p)); s != "" {
					return s
				}
			}
		}
		return ""
	}
	return get("FileDescription"), get("CompanyName")
}

var (
	wintrust     = windows.NewLazySystemDLL("wintrust.dll")
	pCatAcquire  = wintrust.NewProc("CryptCATAdminAcquireContext2")
	pCatRelease  = wintrust.NewProc("CryptCATAdminReleaseContext")
	pCatHash     = wintrust.NewProc("CryptCATAdminCalcHashFromFileHandle2")
	pCatEnum     = wintrust.NewProc("CryptCATAdminEnumCatalogFromHash")
	pCatRelCat   = wintrust.NewProc("CryptCATAdminReleaseCatalogContext")
	shell32      = windows.NewLazySystemDLL("shell32.dll")
	pExtractIcon = shell32.NewProc("ExtractIconExW")
	user32       = windows.NewLazySystemDLL("user32.dll")
	pGetIconInfo = user32.NewProc("GetIconInfo")
	pDestroyIcon = user32.NewProc("DestroyIcon")
	pGetDC       = user32.NewProc("GetDC")
	pReleaseDC   = user32.NewProc("ReleaseDC")
	gdi32        = windows.NewLazySystemDLL("gdi32.dll")
	pGetObject   = gdi32.NewProc("GetObjectW")
	pGetDIBits   = gdi32.NewProc("GetDIBits")
	pDeleteObj   = gdi32.NewProc("DeleteObject")
)

func signature(path string) int {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0
	}
	f := windows.WinTrustFileInfo{FilePath: p}
	f.Size = uint32(unsafe.Sizeof(f))
	d := windows.WinTrustData{UIChoice: windows.WTD_UI_NONE, RevocationChecks: windows.WTD_REVOKE_NONE, UnionChoice: windows.WTD_CHOICE_FILE,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&f), StateAction: windows.WTD_STATEACTION_VERIFY, ProvFlags: windows.WTD_CACHE_ONLY_URL_RETRIEVAL}
	d.Size = uint32(unsafe.Sizeof(d))
	action := windows.WINTRUST_ACTION_GENERIC_VERIFY_V2
	err = windows.WinVerifyTrustEx(windows.InvalidHWND, &action, &d)
	d.StateAction = windows.WTD_STATEACTION_CLOSE
	_ = windows.WinVerifyTrustEx(windows.InvalidHWND, &action, &d)
	if err == nil {
		return 1
	}
	code := uint32(0)
	if n, ok := err.(syscall.Errno); ok {
		code = uint32(n)
	}
	switch code {
	case 0x800B0100, 0x800B0001, 0x800B0003: // keine eingebettete Signatur
		if inCatalog(p) {
			return 1
		}
		return 2
	case 0x80096010, 0x800B010C, 0x800B0111: // verändert, widerrufen, gesperrt
		return 3
	case 0x800B0109, 0x800B0101: // selbst ausgestellt, abgelaufen
		return 2
	}
	return 0
}

// inCatalog: Viele Windows-Dateien sind nicht selbst signiert, sondern stehen
// in einem signierten Katalog.
func inCatalog(p *uint16) bool {
	if pCatAcquire.Find() != nil {
		return false
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	alg, _ := windows.UTF16PtrFromString("SHA256")
	var adm uintptr
	if r, _, _ := pCatAcquire.Call(uintptr(unsafe.Pointer(&adm)), 0, uintptr(unsafe.Pointer(alg)), 0, 0); r == 0 {
		return false
	}
	defer pCatRelease.Call(adm, 0)
	var hash [64]byte
	n := uint32(len(hash))
	if r, _, _ := pCatHash.Call(adm, uintptr(h), uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&hash[0])), 0); r == 0 {
		return false
	}
	c, _, _ := pCatEnum.Call(adm, uintptr(unsafe.Pointer(&hash[0])), uintptr(n), 0, 0)
	if c == 0 {
		return false
	}
	pCatRelCat.Call(adm, c, 0)
	return true
}

func fileIcon(path string) string {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return ""
	}
	var ico uintptr
	if r, _, _ := pExtractIcon.Call(uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(&ico)), 0, 1); r == 0 || r == 0xffffffff || ico == 0 {
		return ""
	}
	defer pDestroyIcon.Call(ico)
	var ii struct {
		icon, x, y  uint32
		mask, color uintptr
	}
	if r, _, _ := pGetIconInfo.Call(ico, uintptr(unsafe.Pointer(&ii))); r == 0 {
		return ""
	}
	defer pDeleteObj.Call(ii.mask)
	if ii.color == 0 {
		return ""
	}
	defer pDeleteObj.Call(ii.color)
	var bm struct {
		typ, w, h, wb int32
		planes, bpp   uint16
		bits          uintptr
	}
	if r, _, _ := pGetObject.Call(ii.color, unsafe.Sizeof(bm), uintptr(unsafe.Pointer(&bm))); r == 0 || bm.w <= 0 || bm.h <= 0 || bm.w > 256 || bm.h > 256 {
		return ""
	}
	read := func(b uintptr) []byte {
		hdr := struct {
			size          uint32
			w, h          int32
			planes, bpp   uint16
			comp, img     uint32
			xp, yp        int32
			used, import_ uint32
			pal           [4]uint32
		}{size: 40, w: bm.w, h: -bm.h, planes: 1, bpp: 32}
		buf := make([]byte, int(bm.w)*int(bm.h)*4)
		dc, _, _ := pGetDC.Call(0)
		defer pReleaseDC.Call(0, dc)
		if r, _, _ := pGetDIBits.Call(dc, b, 0, uintptr(bm.h), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&hdr)), 0); r == 0 {
			return nil
		}
		return buf
	}
	px := read(ii.color)
	if px == nil {
		return ""
	}
	alpha := false
	for i := 3; i < len(px); i += 4 {
		alpha = alpha || px[i] != 0
	}
	var mask []byte
	if !alpha {
		mask = read(ii.mask)
	}
	img := image.NewNRGBA(image.Rect(0, 0, int(bm.w), int(bm.h)))
	for i := 0; i < len(px); i += 4 {
		a := px[i+3]
		if !alpha {
			a = 255
			if mask != nil && mask[i] != 0 {
				a = 0
			}
		}
		img.Pix[i], img.Pix[i+1], img.Pix[i+2], img.Pix[i+3] = px[i+2], px[i+1], px[i], a
	}
	var out bytes.Buffer
	if png.Encode(&out, img) != nil {
		return ""
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(out.Bytes())
}

// ---- Autostart über die Aufgabenplanung (startet ohne UAC-Nachfrage) ----

const taskName = "Process Watch"

func (w *winPlatform) Autostart() bool {
	return hidden("schtasks.exe", "/query", "/tn", taskName).Run() == nil
}

func (w *winPlatform) SetAutostart(on bool) error {
	if !w.admin {
		return errNeedAdmin
	}
	if !on {
		return cmdErr(hidden("schtasks.exe", "/delete", "/tn", taskName, "/f"))
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sid := u.User.Sid.String()
	var x bytes.Buffer
	_ = xml.EscapeText(&x, []byte(exe))
	doc := `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<RegistrationInfo><Description>Starts Process Watch in the notification area at sign-in.</Description></RegistrationInfo>
<Triggers><LogonTrigger><Enabled>true</Enabled><UserId>` + sid + `</UserId></LogonTrigger></Triggers>
<Principals><Principal id="Author"><UserId>` + sid + `</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>7</Priority></Settings>
<Actions Context="Author"><Exec><Command>` + x.String() + `</Command><Arguments>--tray</Arguments></Exec></Actions>
</Task>`
	b := []byte{0xff, 0xfe}
	for _, c := range utf16.Encode([]rune(doc)) {
		b = append(b, byte(c), byte(c>>8))
	}
	f, err := os.CreateTemp("", "processwatch-*.xml")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, _ = f.Write(b)
	_ = f.Close()
	return cmdErr(hidden("schtasks.exe", "/create", "/tn", taskName, "/xml", f.Name(), "/f"))
}

func cmdErr(c *exec.Cmd) error {
	out, err := c.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s failed: %s", baseName(c.Path), strings.TrimSpace(strings.ToValidUTF8(string(out), "?")))
	}
	return nil
}

func enablePrivilege(name string) {
	var t windows.Token
	if windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &t) != nil {
		return
	}
	defer t.Close()
	n, _ := windows.UTF16PtrFromString(name)
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	if windows.LookupPrivilegeValue(nil, n, &tp.Privileges[0].Luid) != nil {
		return
	}
	tp.Privileges[0].Attributes = windows.SE_PRIVILEGE_ENABLED
	_ = windows.AdjustTokenPrivileges(t, false, &tp, 0, nil, nil)
}
