# Process Watch

Zeigt in Echtzeit, welche Programme und Prozesse laufen, wer sie gestartet hat und was sie verbrauchen. Schwester-App von Net Watch und File Watch.

Die App ist auf Englisch. Diese Anleitung nennt die englischen Bezeichnungen, wo es hilft.

## Starten

`ProcessWatch.exe` doppelklicken und die Nachfrage der Benutzerkontensteuerung bestätigen. Eine Installation ist nicht nötig.

- Ohne Administratorrechte fehlen Angaben zu Windows-Programmen und sehr kurzlebige Prozesse.
- Die Datei ist nicht signiert. Windows SmartScreen kann deshalb beim ersten Start warnen.
- Benötigt Windows 10 oder 11 (64 Bit) mit der WebView2-Laufzeit. Unter Windows 11 ist sie vorinstalliert.
- `ProcessWatch.exe --demo` startet mit erfundenen Daten und ändert nichts am PC.
- Beim Schließen läuft Process Watch neben der Uhr weiter. Beenden: Rechtsklick auf das Symbol.

## Bereiche

| Bereich | Inhalt |
|---|---|
| Live | Adernpaare vom Starter (links, grün) zum Programm (rechts): ohne gültige Signatur (rot), mit Fenster (gelb), im Hintergrund (blau), Windows (grau). Blaue Ader ist Prozessor, orange Ader ist Speicher |
| Processes | Jeder Prozess mit Starter, Benutzer, CPU, GPU, Speicher, Datenträger und Laufzeit, auch als Baum. Ein Klick zeigt Befehlszeile, Vorfahren, Kinder und Bibliotheken |
| Programs | Alle Prozesse eines Programms zusammengefasst, mit Signatur und Hersteller |
| Resource map | Wer am meisten Speicher, Prozessor oder Grafikspeicher braucht, dazu die Auslastung der Kerne |
| Protection | Eigene Regeln als Satz, Startwächter, Autostart |
| Alerts | Meldungen mit Erklärung und passenden Aktionen |
| History | Auslastung nach Stunde oder Tag und das Startprotokoll (Start log) |

100 % Prozessor bedeutet: alle Kerne zusammen.

## Wovor Process Watch warnt

- Getarnte Systemprozesse und fast gleiche Namen wie `svch0st.exe`, Programme, die sich als Dokument ausgeben, ungültige Signaturen, unbekannte Programme aus Temp und Downloads
- Verdächtige Befehle: gelöschte Wiederherstellungspunkte, versteckte PowerShell-Befehle (mit Klartext), abgeschalteter Virenschutz, Word oder PDF-Programme, die eine Befehlszeile öffnen
- Abstürze mit Grund, Dauerlast, ständig wachsender Speicherverbrauch, fast voller Speicher
- Neue Autostart-Einträge und Programme, die zum ersten Mal laufen

Neue Programme meldet Process Watch erst nach einer Lernphase von 30 Minuten. Ein Virenscanner ist es nicht.

## Eingreifen

- **Pause** friert ein Programm ein, bis es fortgesetzt oder beendet wird, auch wenn Process Watch geschlossen wird. Windows-Programme lassen sich nicht anhalten.
- **End** beendet einen Prozess, ein Programm oder einen Prozess samt allem, was er gestartet hat.
- **Regeln** melden, pausieren oder beenden bei Start, Ende, Absturz, hoher CPU-Last oder hohem Speicherverbrauch.
- **Launch guard** (Startwächter, anfangs aus) pausiert neue Programme ohne gültige Signatur und fragt nach. Wer selbst kompiliert, trägt vorher seinen Projektordner unter „Trusted folders“ ein, zum Beispiel `D:\DEV`.
- **Starts with Windows** schaltet Autostart-Einträge mit demselben Schalter wie der Task-Manager. Dienste und geplante Aufgaben sind nicht aufgeführt.

## Grenzen

- Regeln und Startwächter greifen kurz nach dem Start ein, meist innerhalb einer Sekunde, und nur, solange Process Watch läuft. Sehr schnelle Programme können vorher fertig sein. Ein Verbot vor dem Start bräuchte einen Kernel-Treiber.
- Endet der Starter eines Programms, bevor Process Watch läuft, ist er nicht mehr zu ermitteln („Starter has ended“).
- GPU-Werte kommen von Windows und erscheinen nur, wenn der Grafiktreiber sie liefert.
- Der Zugriff auf „Disk“ enthält alles, was Windows als Ein- und Ausgabe zählt, zum Teil auch Netzwerk.

## Daten

Alles liegt in `%LOCALAPPDATA%\ProcessWatch`. Process Watch sendet nichts ins Netz.

Das Startprotokoll enthält Programm, Starter, Benutzer, Befehlszeile und Rückgabewert, 30 Tage lang. Erkennbare Kennwörter und Schlüssel in Befehlszeilen werden darin geschwärzt, das gelingt aber nicht in jedem Fall. Abschalten: Settings, „Include command lines“ oder „Keep a start log“.

Zum Entfernen: Autostart (Start with Windows) abschalten, angehaltene Programme fortsetzen, dann die EXE und den Datenordner löschen.

## Fehlersuche

`ProcessWatch.exe --selbsttest=C:\Temp\bericht.txt` prüft alle Windows-Schnittstellen und schreibt einen Bericht.

## Quellcode

Im Ordner `quellcode`, gebaut mit `build.bat` (Go ab 1.26). Alle Bibliotheken liegen bei.

- Oberfläche: `ui/`, Kern: `engine.go`, Rohdaten: `parse.go`, Erkennung: `detect.go`, Regeln und Startwächter: `rules.go`, Klartext zu Prozessen: `explain.go`, Protokoll: `journal.go`, Windows: `win_*.go`
- Bibliotheken: go-webview2, go-winloader, go-ole, golang.org/x/sys, Lizenzen jeweils in `third_party/`.
