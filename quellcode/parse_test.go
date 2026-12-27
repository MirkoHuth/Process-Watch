package main

import (
	"testing"
	"unicode/utf16"
)

func enc(parts ...any) (b []byte) {
	for _, p := range parts {
		switch x := p.(type) {
		case uint64:
			b = le.AppendUint64(b, x)
		case int:
			b = le.AppendUint32(b, uint32(x))
		case uint32:
			b = le.AppendUint32(b, x)
		case []byte:
			b = append(b, x...)
		case string:
			for _, c := range utf16.Encode([]rune(x)) {
				b = le.AppendUint16(b, c)
			}
			b = append(b, 0, 0)
		}
	}
	return
}

func TestProcEvents(t *testing.T) {
	const img = `\Device\HarddiskVolume3\Tools\ä.exe`
	u := func(n int) uint64 { return uint64(n) }
	for v, d := range map[uint8][]byte{
		0: enc(77, u(500), 66, 1, img), 1: enc(77, u(500), 66, 1, 0, img), 2: enc(77, u(500), 66, 1, 0, img, 0, 0, "", ""),
		3: enc(77, u(9), u(500), 66, u(8), 1, 0, 1, 1, []byte{1, 1, 0, 0, 0, 0, 0, 16, 0, 48, 0, 0}, img, 0, 0, "", ""),
	} {
		e, ok := parseProcEvent(1, v, 9, d)
		if !ok || e.PID != 77 || e.PPID != 66 || e.Start != 500 || e.Path != img {
			t.Errorf("Start V%d: %+v %v", v, e, ok)
		}
	}
	for v, d := range map[uint8][]byte{1: enc(77, u(500), u(900), uint32(0xC0000005), 0), 2: enc(77, u(9), u(500), u(900), uint32(0xC0000005), 0)} {
		e, ok := parseProcEvent(2, v, 0, d)
		if !ok || e.Start != 500 || e.Time != 900 || e.Exit != 0xC0000005 {
			t.Errorf("Ende V%d: %+v", v, e)
		}
	}
	sid := []byte{1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 233, 3, 0, 0}
	head := enc(uint64(0xffff800011112222), 77, 66, 1, 259, u(0x1ad000))
	for v, h := range map[uint8][]byte{3: head, 4: append(append([]byte{}, head...), 0, 0, 0, 0)} {
		b := append(append([]byte{}, h...), enc(uint64(0xffffc00000001111), u(0), sid, []byte("a.exe\x00"), `"C:\a.exe" --ü 1`)...)
		e, s, ok := parseClassic(1, v, 5, b)
		if !ok || e.PID != 77 || e.PPID != 66 || e.Cmd != `"C:\a.exe" --ü 1` || string(s) != string(sid) {
			t.Errorf("Klassisch V%d: %+v %v", v, e, ok)
		}
	}
	for n := 0; n < len(head)+20; n++ { // abgeschnittene Daten dürfen nie abstürzen
		parseClassic(1, 4, 0, make([]byte, n))
		parseProcEvent(1, 3, 0, make([]byte, n))
		parseProcEvent(2, 2, 0, make([]byte, n))
		lnkTarget(make([]byte, n))
	}
}

func TestSnapshot(t *testing.T) {
	mk := func(pid int, name string, wait uint32, last bool) []byte {
		n := enc(name)
		b := make([]byte, 256+80+len(n))
		if !last {
			le.PutUint32(b, uint32(len(b)))
		}
		le.PutUint32(b[4:], 1)
		le.PutUint64(b[8:], 5e6)
		le.PutUint64(b[32:], 1000)
		le.PutUint64(b[40:], 3)
		le.PutUint64(b[48:], 4)
		le.PutUint16(b[56:], uint16(len(n)-2))
		le.PutUint64(b[80:], uint64(pid))
		le.PutUint64(b[88:], 4)
		le.PutUint32(b[256+68:], 5)
		le.PutUint32(b[256+72:], wait)
		copy(b[336:], n)
		return b
	}
	a, b := mk(10, "eins.exe", 5, false), mk(20, "zwei.exe", 6, true)
	le.PutUint64(a[64:], 0x10000+336)
	le.PutUint64(b[64:], 0x10000+uint64(len(a))+336)
	l := parseSnapshot(append(a, b...), 0x10000)
	if len(l) != 2 || l[0].Name != "eins.exe" || !l[0].Frozen || l[1].Name != "zwei.exe" || l[1].Frozen || l[0].CPU != 7 || l[1].PID != 20 || l[1].PPID != 4 {
		t.Fatalf("%+v", l)
	}
}

func TestExplain(t *testing.T) {
	for _, c := range [][3]string{
		{`C:\P\python.exe`, `python.exe -u train.py --x`, "train.py"}, {`C:\P\python.exe`, `python -m http.server 80`, "Module http.server"},
		{`C:\F\chrome.exe`, `"C:\F\chrome.exe" --type=renderer --x`, "Page or extension"}, {`C:\F\chrome.exe`, `chrome.exe --type=utility --utility-sub-type=network.mojom.NetworkService`, "Network"},
		{`C:\J\java.exe`, `java -Xmx4g -jar "C:\My Apps\server.jar"`, "server.jar"}, {`C:\n\node.exe`, `node C:/x/index.js`, "index.js"}, {`C:\x\foo.exe`, `foo bar`, ""},
	} {
		if g := explain(&Proc{Cmd: c[1]}, &App{Path: c[0]}); g != c[2] {
			t.Errorf("%s: %q statt %q", c[1], g, c[2])
		}
	}
	for in, want := range map[string]string{
		`x --password hunter2 -v`: `x --password ••• -v`, `x --api-key="a b" y`: `x --api-key=••• y`, `git clone https://me:geheim@host/r`: `git clone https://me:•••@host/r`,
		`curl -H "Authorization: Bearer abcdefghijkl"`: `curl -H "Authorization: Bearer •••"`, `train.py --model pump`: `train.py --model pump`,
	} {
		if g := mask(in); g != want {
			t.Errorf("%q: %q statt %q", in, g, want)
		}
	}
	if lookalike("svch0st.exe") != "svchost.exe" || lookalike("scvhost.exe") != "svchost.exe" || lookalike("firefox.exe") != "" || lookalike("svchost.exe") != "" {
		t.Error("lookalike")
	}
	if crashText(1) != "" || crashText(0xC000013A) != "" || crashText(0xC0000005) == "" {
		t.Error("crashText")
	}
}
