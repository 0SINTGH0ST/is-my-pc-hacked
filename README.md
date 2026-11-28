# Is My PC Hacked?

A **read-only** Windows security check-up you can run in one command. It looks at the five places compromise actually shows up — network connections, startup persistence, the process tree, logon activity, and Windows Defender — and gives you a plain-English verdict.

**It changes nothing on your system.** No settings touched, no files modified, no "fixes" applied. It only reads and reports.

```powershell
.\Is-MyPCHacked.ps1
```

![screenshot](screenshot.png)

## What it checks

| # | Check | What it's looking for |
|---|-------|----------------------|
| 1 | **Network** | Who your PC is talking to right now, whether those programs are code-signed, and anything running from a temp/Downloads/Public folder. Also lists ports open to the whole network. |
| 2 | **Persistence** | Run keys, Startup folders, and non-Microsoft scheduled tasks — the usual places malware hides to survive a reboot. Flags encoded commands, `IEX`, `DownloadString`, `certutil`, and friends. |
| 3 | **Processes** | Office or a PDF reader spawning a shell, system process names (`svchost`, `lsass`…) running from the wrong folder, suspicious command lines, and duplicate `lsass.exe`. |
| 4 | **Logons** | Failed logons, successful *remote* logons, brand-new user accounts, RDP status, and who's in the local Administrators group. (Needs admin for the Security log.) |
| 5 | **Defender** | Real-time + tamper protection, signature age, exclusions (malware loves to add itself here), and any detections in the last 30 days. |

Each finding is rated **HIGH / MEDIUM / LOW** and collected into a verdict at the end. A flag means *investigate*, not *you're definitely hacked*.

## Usage

```powershell
# Basic scan
.\Is-MyPCHacked.ps1

# Save a timestamped report to your Desktop
.\Is-MyPCHacked.ps1 -Report

# Look back 72 hours in the logs instead of the default 24
.\Is-MyPCHacked.ps1 -Hours 72
```

Run it in an **Administrator** PowerShell for the full picture — the Security-log checks (failed/remote logons, new accounts) and Defender exclusions need elevation. It still runs fine without admin; those sections just say so.

### If PowerShell blocks the script

Windows won't run unsigned scripts by default. Either unblock this one file:

```powershell
Unblock-File .\Is-MyPCHacked.ps1
```

or allow local scripts for your user:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

## Requirements

- Windows 10 or 11
- Windows PowerShell 5.1 (built in) or PowerShell 7+
- Administrator for the full logon/Defender checks (optional)

## How to read the results

- **Green `[+]`** — checked, looks fine.
- **Yellow/Red `[!]`** — a finding worth a look, with its severity.
- **Verdict** — a HIGH/MEDIUM/LOW tally. Search any HIGH item before you panic; plenty of legitimate software is unsigned or runs from odd folders.

This is a triage tool, not a replacement for a full AV/EDR scan. If it turns up something real, follow up with `Start-MpScan -ScanType QuickScan` and disconnect from the network if you're worried.

## License

MIT — see [LICENSE](LICENSE). Use it, fork it, put it in your own toolkit.

---

Built by **OSINTGH0ST**. Part of the *Is My PC Hacked?* series.
