package main

import (
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Kern und echte Windows-Schnittstellen zusammen.
func TestLive(t *testing.T) {
	w := newWinPlatform()
	e := NewEngine(w, t.TempDir())
	w.mapDrives()
	e.scan(time.Now(), true)
	work(e)
	c := exec.Command("cmd.exe", "/c", "pause")
	in, _ := c.StdinPipe()
	defer in.Close()
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1200 * time.Millisecond)
	e.scan(time.Now(), true)
	p := e.pids[uint32(c.Process.Pid)]
	if p == nil {
		t.Fatal("Prozess fehlt")
	}
	t.Logf("%d Prozesse, %+v, Last %+v", len(e.pids), *p, e.sys)
	if !p.Own || p.Old || !strings.HasSuffix(strings.ToLower(p.App), `\cmd.exe`) || time.Since(p.Began).Abs() > 10*time.Second {
		t.Error("Angaben falsch")
	}
	if e.kill(p.UID) == nil {
		t.Error("Eigene Kindprozesse sind geschützt")
	}
	if err := w.Kill(p.PID, p.Start); err != nil {
		t.Error(err)
	}
	_ = c.Wait()
	e.scan(time.Now(), true)
	if p.live() {
		t.Error("Ende nicht bemerkt")
	}
	l := w.StartEntries()
	t.Log(l)
}
