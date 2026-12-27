package main

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"strings"
)

//go:embed ui/index.html ui/style.css ui/app.js
var uiFS embed.FS

// page setzt die Oberfläche zu einer einzigen Seite zusammen.
func page() string {
	rd := func(n string) string { b, _ := uiFS.ReadFile("ui/" + n); return string(b) }
	h := rd("index.html")
	// Nur Skripte mit dieser Zufallszahl dürfen laufen. Eingeschleuster Code aus
	// fremden Host- oder Programmnamen bleibt damit wirkungslos.
	var n [16]byte
	_, _ = rand.Read(n[:])
	h = strings.ReplaceAll(h, "__NONCE__", hex.EncodeToString(n[:]))
	h = strings.Replace(h, "/*STYLE*/", rd("style.css"), 1)
	return strings.Replace(h, "/*APP*/", rd("app.js"), 1)
}
