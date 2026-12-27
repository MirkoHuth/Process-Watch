# Process Watch

**See which programs run on your Windows PC, what started them and what they use, and get warned when something looks suspicious.**

[Deutsche Anleitung](LIESMICH.md) · [Build from source](#build-from-source) · [Privacy](#privacy) · Sister apps: [Net Watch](https://github.com/MirkoHuth/Net-Watch), [File Watch](https://github.com/MirkoHuth/File-Watch), [LAN Watch](https://github.com/MirkoHuth/LAN-Watch), [Defender Watch](https://github.com/MirkoHuth/Defender-Watch)

![Live view: starters on the left, the programs they started on the right](docs/screenshots/live.png)

*All screenshots show the built-in demo mode with made-up data.*

## Features

- **Live view:** what started which program, and how much processor and memory it uses right now
- **Processes:** starter, user, CPU, GPU, memory, disk and running time, as a list or a tree. One click shows command line, ancestors, children and libraries
- **Alerts with explanations:** what happened, what it may mean and which action fits
- **Pause and end:** freeze a program, or end it together with everything it started
- **Rules as sentences:** "When any program from Downloads starts, pause it and alert me"
- **Launch guard:** holds new programs without a valid signature and asks you first (off by default)
- **Autostart:** switch entries on and off, just like in Task Manager
- **Resource map and history:** who needs the most, by hour or day, with CSV export
- **One file:** a single EXE, no installation, light and dark theme

## Screenshots

| Processes | Programs |
|---|---|
| ![List of processes with their load](docs/screenshots/procs.png) | ![Programs with signature and load](docs/screenshots/apps.png) |
| **Resource map** | **Protection** |
| ![Programs sized by memory use](docs/screenshots/map.png) | ![Rule written as a sentence](docs/screenshots/protect.png) |
| **Alerts** | **History** |
| ![Alerts with explanation and actions](docs/screenshots/alerts.png) | ![Processor and memory use over time](docs/screenshots/usage.png) |

<details>
<summary>Dark theme</summary>

![Live view in the dark theme](docs/screenshots/live-dark.png)

</details>

## Getting started

You need 64-bit Windows 10 or 11 with the Microsoft Edge WebView2 runtime, which Windows 11 already includes.

1. Get `ProcessWatch.exe` from the [Releases page](https://github.com/MirkoHuth/Process-Watch/releases), or [build it yourself](#build-from-source).
2. Start it and confirm the administrator prompt. Without these rights, details about Windows programs and very short-lived processes are missing.

The EXE is not signed, so Windows SmartScreen may warn on first start.

To look around without touching your PC, start the demo:

```
ProcessWatch.exe --demo
```

Closing the window keeps Process Watch running in the notification area. To quit, right-click its icon.

## What it warns about

- Programs disguised as system processes, including lookalike names such as `svch0st.exe`
- Programs posing as documents, invalid signatures, and unknown programs from Temp or Downloads
- Suspicious commands: deleted restore points, hidden PowerShell commands (shown in plain text), disabled virus protection
- Word or PDF programs that open a command line
- Crashes with their reason, constant load, steadily growing memory use and nearly full memory
- New autostart entries, and programs that run for the first time

Process Watch reports new programs only after a learning phase of 30 minutes.

## Limits

- Process Watch is **not a virus scanner**.
- **Rules and the launch guard act shortly after a program starts, not before it,** usually within a second, and only while Process Watch is running. Very fast programs can finish first. Blocking them beforehand would need a kernel driver.
- If a starter ended before Process Watch was running, it can no longer be identified ("Starter has ended").
- GPU values appear only if the graphics driver provides them.
- "Disk" includes everything Windows counts as input and output, some of it network traffic.
- The autostart list does not include services and scheduled tasks.

## Good to know

- A paused program **stays paused when Process Watch is closed**, until you resume or end it. Windows' own programs cannot be paused.
- If you compile your own programs, add your project folder to "Trusted folders" before you turn on the launch guard.
- 100 % processor means all cores together.

## Privacy

Process Watch sends nothing over the network. Everything it records stays in `%LOCALAPPDATA%\ProcessWatch`.

The start log keeps program, starter, user, command line and exit code for 30 days. Passwords and keys it recognizes in command lines are blanked out, but **this does not catch every case**. To turn it off, open Settings and switch off "Include command lines" or "Keep a start log".

## Troubleshooting

This checks all Windows interfaces and writes a report. The folder must exist:

```
ProcessWatch.exe --selbsttest=C:\Temp\report.txt
```

The report is in German and can list programs running on your PC, so read it before you share it.

## Build from source

You need [Go](https://go.dev/dl/) 1.26 or later. No C compiler is required, and all libraries are included.

```
cd quellcode
build.bat
```

This runs the tests and writes `ProcessWatch.exe` to the main folder.

On Linux or macOS, `go run .` in `quellcode` serves the interface with demo data at `http://127.0.0.1:8079`.

| Path | Contents |
|---|---|
| `quellcode/ui/` | Interface (HTML, CSS, JavaScript) |
| `quellcode/engine.go` | Core |
| `quellcode/parse.go` | Raw data from Windows |
| `quellcode/detect.go` | Detection and alerts |
| `quellcode/rules.go` | Rules and launch guard |
| `quellcode/explain.go` | Plain-language process descriptions |
| `quellcode/journal.go` | Start log |
| `quellcode/win_*.go` | Windows integration |
| `quellcode/third_party/` | Included libraries |

Code comments are in German.

## License

[MIT](LICENSE). The libraries in `quellcode/third_party/` keep their own licenses: go-webview2 (MIT), go-ole (MIT), go-winloader (ISC), golang.org/x/sys (BSD) and the Microsoft WebView2 loader (BSD style).
