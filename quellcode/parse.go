package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"
)

// Auswertung der Rohdaten von Windows. Bewusst ohne Windows-Aufrufe, damit
// sich die Logik überall testen lässt.

var le = binary.LittleEndian

func wstr(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		c := le.Uint16(b[i:])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

// parseSnapshot liest SYSTEM_PROCESS_INFORMATION (x64). base ist die Adresse,
// an der b im Speicher lag, denn die Namen sind als Zeiger abgelegt.
func parseSnapshot(b []byte, base uint64) (out []Snap) {
	for at := 0; at+256 <= len(b); {
		e := b[at:]
		next := int(le.Uint32(e))
		s := Snap{Threads: le.Uint32(e[4:]), Mem: le.Uint64(e[8:]), Start: int64(le.Uint64(e[32:])), CPU: le.Uint64(e[40:]) + le.Uint64(e[48:]),
			PID: uint32(le.Uint64(e[80:])), PPID: uint32(le.Uint64(e[88:])), Handles: le.Uint32(e[96:]), Session: le.Uint32(e[100:]),
			Commit: le.Uint64(e[200:]), RB: le.Uint64(e[232:]), WB: le.Uint64(e[240:])}
		if s.Mem == 0 {
			s.Mem = le.Uint64(e[144:])
		}
		n, p := int(le.Uint16(e[56:])), le.Uint64(e[64:])
		if off := p - base; p >= base && off+uint64(n) <= uint64(len(b)) {
			s.Name = wstr(b[off : off+uint64(n)])
		}
		s.Frozen = s.Threads > 0
		for i := 0; i < int(s.Threads); i++ {
			t := 256 + i*80
			if t+80 > len(e) {
				s.Frozen = false
				break
			}
			if le.Uint32(e[t+68:]) != 5 || le.Uint32(e[t+72:]) != 5 { // wartet, Grund: angehalten
				s.Frozen = false
				break
			}
		}
		if s.PID != 0 {
			out = append(out, s)
		}
		if next == 0 {
			break
		}
		at += next
	}
	return
}

// imageName sucht den Programmpfad in einem Prozessstart-Ereignis. Der Aufbau
// unterscheidet sich je Windows-Version, der Pfad beginnt aber immer gleich.
func imageName(d []byte) string {
	mark := []byte{'\\', 0, 'D', 0, 'e', 0, 'v', 0, 'i', 0, 'c', 0, 'e', 0, '\\', 0}
	if i := bytes.Index(d, mark); i >= 0 {
		return wstr(d[i:])
	}
	return ""
}

// parseProcEvent wertet „Microsoft-Windows-Kernel-Process“ aus.
func parseProcEvent(id uint16, ver uint8, t int64, d []byte) (ProcEvent, bool) {
	if len(d) < 4 {
		return ProcEvent{}, false
	}
	e := ProcEvent{PID: le.Uint32(d), Time: t}
	o := 4
	switch id {
	case 1:
		if ver >= 3 {
			o += 8 // laufende Nummer
		}
		if len(d) < o+12 {
			return e, false
		}
		e.Kind, e.Start, e.PPID, e.Path = evStart, int64(le.Uint64(d[o:])), le.Uint32(d[o+8:]), imageName(d)
	case 2:
		if ver >= 2 {
			o += 8
		}
		if len(d) < o+20 {
			return e, false
		}
		e.Kind, e.Start, e.Time, e.Exit = evStop, int64(le.Uint64(d[o:])), int64(le.Uint64(d[o+8:])), le.Uint32(d[o+16:])
	default:
		return e, false
	}
	return e, e.PID > 4
}

// parseClassic wertet das ältere Prozess-Ereignis des Kernels aus. Nur dieses
// enthält die Befehlszeile, und zwar auch bei sehr kurzlebigen Prozessen.
func parseClassic(op, ver uint8, t int64, d []byte) (e ProcEvent, sid []byte, ok bool) {
	if op != 1 || len(d) < 40 {
		return
	}
	e = ProcEvent{Kind: evCmd, PID: le.Uint32(d[8:]), PPID: le.Uint32(d[12:]), Time: t}
	tries := []int{36, 32}
	if ver < 4 {
		tries = []int{32, 36}
	}
	for _, o := range tries {
		p := o
		var id []byte
		if le.Uint32(d[p:]) == 0 {
			p += 4
		} else {
			p += 16
			if p+8 > len(d) || d[p] != 1 || d[p+1] == 0 || d[p+1] > 15 {
				continue
			}
			n := 8 + 4*int(d[p+1])
			if p+n > len(d) {
				continue
			}
			id = d[p : p+n]
			p += n
		}
		i := bytes.IndexByte(d[p:], 0)
		if i < 1 {
			continue
		}
		good := true
		for _, c := range d[p : p+i] {
			good = good && c >= 0x20
		}
		if !good {
			continue
		}
		e.Cmd = strings.TrimSpace(wstr(d[p+i+1:]))
		return e, id, e.Cmd != "" && e.PID > 4
	}
	return e, nil, false
}

// Ende mit einem Fehler von Windows. Alles andere sind Rückgabewerte, die ein
// Programm selbst wählt und die nichts Schlechtes bedeuten müssen.
var crashCodes = map[uint32]string{
	0xC0000005: "It accessed memory that it is not allowed to use",
	0xC0000006: "A file it needs could not be read, for example from an unplugged drive",
	0xC0000017: "Not enough memory was available",
	0xC000001D: "It ran an instruction that this processor does not support",
	0xC0000094: "It divided by zero",
	0xC00000FD: "It ran out of stack space, often an endless repetition",
	0xC0000135: "A library (DLL) it needs is missing",
	0xC0000139: "A library (DLL) it needs is the wrong version",
	0xC0000142: "A library (DLL) it needs could not be started",
	0xC0000374: "It damaged its own memory",
	0xC0000409: "It detected an internal error and stopped itself",
	0xC0000417: "It passed an invalid value to a Windows function",
	0xC000041D: "An unhandled error occurred while it was handling a window message",
	0xC0000602: "It stopped itself because of an internal error",
	0xE0434352: "A .NET error was not handled",
	0xE06D7363: "A C++ error was not handled",
	0x80000003: "It hit a breakpoint, usually an internal check that failed",
	0xCFFFFFFF: "It no longer responded and was closed",
}

func crashText(c uint32) string {
	if s, ok := crashCodes[c]; ok {
		return s
	}
	if c>>28 == 0xC && c != 0xC000013A && c != 0xC000026B && c != 0xC0000001 && c < 0xC0010000 {
		return "Windows reported an error"
	}
	return ""
}

func exitCode(c uint32) string {
	if c > 0xffff {
		return fmt.Sprintf("0x%08X", c)
	}
	return fmt.Sprint(c)
}

// lnkTarget liest das Ziel einer Verknüpfung.
func lnkTarget(b []byte) string {
	if len(b) < 78 || le.Uint32(b) != 0x4C {
		return ""
	}
	fl, o := le.Uint32(b[20:]), 76
	if fl&1 != 0 {
		o += 2 + int(le.Uint16(b[o:]))
	}
	if fl&2 == 0 || o+36 > len(b) {
		return ""
	}
	l := b[o:]
	if n := int(le.Uint32(l)); n < 28 || n > len(l) {
		return ""
	} else {
		l = l[:n]
	}
	if le.Uint32(l[8:])&1 == 0 {
		return ""
	}
	if le.Uint32(l[4:]) >= 0x24 && len(l) >= 36 {
		if u := int(le.Uint32(l[28:])); u > 0 && u < len(l) {
			return wstr(l[u:])
		}
	}
	p := int(le.Uint32(l[16:]))
	if p <= 0 || p >= len(l) {
		return ""
	}
	i := bytes.IndexByte(l[p:], 0)
	if i < 0 {
		return ""
	}
	r := make([]rune, i) // ältere Verknüpfungen: westeuropäischer Zeichensatz
	for k, c := range l[p : p+i] {
		r[k] = rune(c)
	}
	return string(r)
}
