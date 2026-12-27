//go:build !windows

package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"sync"
)

// Nur für die Entwicklung: Oberfläche mit Simulation im Browser.
func main() {
	dir := os.Getenv("PW_DATA")
	if dir == "" {
		dir = "/tmp/pwdata"
	}
	e := NewEngine(NewSim(), dir)
	var mu sync.Mutex
	var last []byte
	e.OnTick = func(b []byte) { mu.Lock(); last = b; mu.Unlock() }
	if os.Getenv("PW_OLD") != "" {
		e.st.Born -= 86400
	}
	e.Start()
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, page())
	})
	http.HandleFunc("/tick", func(w http.ResponseWriter, r *http.Request) { mu.Lock(); w.Write(last); mu.Unlock() })
	http.HandleFunc("/call", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		v, err := e.Call(r.URL.Query().Get("m"), b)
		out := map[string]any{"v": v}
		if err != nil {
			out["e"] = err.Error()
		}
		json.NewEncoder(w).Encode(out)
	})
	log.Fatal(http.ListenAndServe("127.0.0.1:8079", nil))
}
