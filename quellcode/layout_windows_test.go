package main

import (
	"testing"
	"unsafe"
)

func TestLayout(t *testing.T) {
	var l traceLogfile
	var p traceProps
	var r eventRecord
	var n notifyData
	for k, v := range map[string][2]uintptr{
		"logfile": {unsafe.Sizeof(l), 448}, "cb": {unsafe.Offsetof(l.EventRecordCallback), 424}, "ctx": {unsafe.Offsetof(l.Context), 440},
		"props": {unsafe.Offsetof(p.name), 120}, "flags": {unsafe.Offsetof(p.EnableFlags), 72}, "userdata": {unsafe.Offsetof(r.UserData), 96}, "id": {unsafe.Offsetof(r.ID), 40}, "op": {unsafe.Offsetof(r.Opcode), 45},
		"len": {unsafe.Offsetof(r.UserLen), 86}, "pdh": {unsafe.Sizeof(pdhItem{}), 24}, "notify": {unsafe.Sizeof(n), 976},
	} {
		if v[0] != v[1] {
			t.Errorf("%s: %d statt %d", k, v[0], v[1])
		}
	}
}
