# 🤖 NemesIIS ARTEX Hunt

Read-only PowerShell hunt for **ARTEX** activity on IIS / ASP.NET servers attacked through **NemesIIS (CVE-2026-142748)**. ARTEX is an open-source "agentic" AI penetration-testing framework that attackers have used after exploiting NemesIIS. Its agents look for **ASP.NET machine keys, cloud tokens, Vault tokens and connection strings**, so the attacker can get back in **after the server is patched**.

Companion to the Vairav Security Advisory **VTS-SA-2026-1213-NEMESIISARTEX**. It complements the NemesIIS tools from advisory VTS-SA-2026-1210-NEMESIIS ([CVE-2026-142748-NemesIIS-Checker](https://github.com/3tternp/CVE-2026-142748-NemesIIS-Checker)): those look for the exploit itself; this one looks for what ARTEX does next and tells you which secrets to rotate.

> ✅ **Safe to run on production.** The script only reads. It does not install updates, change configuration, recycle application pools, delete files, send network traffic, or print secret values.

> ⚠️ **Tested on Linux PowerShell 7.5 only** (143 offline tests with synthetic fixtures, plus end-to-end runs in log and offline mode). The Windows host checks have **not yet been run on a Windows server**. The included GitHub Actions workflow runs the tests on Windows PowerShell 5.1 and PowerShell 7 on `windows-latest`.

## ⚠️ The threat in brief

| Item | Detail |
|---|---|
| Entry point | NemesIIS, CVE-2026-142748: remote code execution in classic ASP.NET on .NET Framework under IIS (CVSS 9.8). Fixed 8 Dec 2026, mass exploitation since 9 Dec 2026 |
| Second IIS flaw | CVE-2026-105519: IIS access-restriction bypass, fixed by the out-of-band update of 10 Dec 2026 |
| ARTEX | Open-source AI pentest framework (Go backend, LLM planner and worker agents). Published July 2026 by GitHub user Autumn-27, removed in October 2026, still available through thousands of forks |
| What ARTEX did on NemesIIS victims (Microsoft) | `cmd /c echo artex-7421` marker, machineKey searches, password-hash queries, Azure Arc identity endpoint probes, HashiCorp Vault / token / connection-string searches, IPC$ / NETLOGON / SYSVOL access, `sh.aspx` written under an Office Web Apps web root, PrintSpoofer and GodPotato, Redis probes |
| Why patching is not enough | Stolen machine keys keep working after the update. Rotate them, and every other secret on an exposed server |

## 🔍 What it checks

### Host mode (Windows server, run elevated)

1. **Patch state.** `System.Web.dll` against the 8 Dec .NET Framework fixed builds (NemesIIS), the OS build against the 10 Dec out-of-band IIS update (CVE-2026-105519, hotpatch-aware), pending restart, Windows Server 2012 / 2012 R2 (no fix).
2. **Exposure window.** If the .NET fix is missing, or was installed after **09 Dec 2026 07:33 UTC** (first exploitation seen by Bitdefender), the script says the server's **machine keys and secrets must be treated as stolen**.
3. **ARTEX activity in process history** (Sysmon 1, Security 4688 with command lines, PowerShell 4104):

   | Rule | What it matches | Source |
   |---|---|---|
   | ARTEX-MARKER | `artex-NNNN` echo markers (`cmd /c echo artex-7421`) | Microsoft |
   | ARTEX-STATUS | ARTEX status labels such as `ARTEX-P5-` | eSentire, Bitdefender |
   | MACHINEKEY-HUNT | `findstr` / `Select-String` / `type` for `machineKey` in web.config, machine.config, Framework Config folders | Microsoft, Sophos |
   | AUTOGENKEY | Registry queries for ASP.NET auto-generated keys (`AutoGenKeyV4`) | Sophos |
   | ARC-IMDS | Azure Arc identity endpoint `localhost:40342`, `IDENTITY_ENDPOINT`, Arc token folder | Microsoft, Microsoft Learn |
   | CLOUD-IMDS | `169.254.169.254` and other metadata services | Microsoft |
   | VAULT-HUNT | `VAULT_TOKEN`, `VAULT_ADDR`, `.vault-token`, `hvs.` tokens, `vault` CLI | Microsoft |
   | SECRET-SEARCH | Searches for connection strings, passwords, cloud keys | Microsoft, Huntress |
   | DOMAIN-SHARES | `\\dc\IPC$`, `\\dc\NETLOGON`, `\\dc\SYSVOL` | Microsoft |
   | DOMAIN-DISCOVERY | `nltest /dclist`, `net group "Domain Admins"`, `dsquery`, `cpassword` | Microsoft, eSentire |
   | POTATO | GodPotato, PrintSpoofer, JuicyPotato, SweetPotato, EfsPotato | Microsoft, Huntress |
   | REDIS-PROBE | `redis-cli`, port 6379 | Microsoft |
   | WEBSHELL-WRITE | Writing `sh.aspx` or other script pages into web or Office Web Apps folders | Microsoft |
   | WEBHOOK-RELAY | `webhook.site`, `nip.io`, `sslip.io`, file-drop services | Microsoft, eSentire |
   | SECRET-FILE | `.aws\credentials`, `.azure`, `.kube\config`, `.ssh`, `.env`, `.claude`, `.codex` | Microsoft, ReversingLabs |
   | ENCODED-PS | Hidden / encoded PowerShell | eSentire |
   | ARTEX-PANEL-KIT | `WinWatchdog` task, `C:\ProgramData\winsvc.exe`, `zoom.exe` + `WINMM.dll` side-load | eSentire |
   | IOC-ADDRESS | ARTEX panel `179.43.140.215`, FleetAgent C2 `179.43.175.22` | eSentire |

   Medium rules are raised to High when the parent process is `w3wp.exe`. Sequence rules:
   - **Machine-pace burst:** 10 or more shell / download processes from a web worker within 5 minutes (Microsoft's ARTEX hunting threshold).
   - **Exploit chain:** `w3wp.exe` starts `vbc.exe` / `csc.exe`, then a shell within 10 seconds (Microsoft, server A).
   - **Secret sweep:** three or more kinds of credential files touched within 10 minutes (Microsoft).
4. **Files.** Short web-shell names (`sh.aspx`, `cmd1.aspx`, ...) in every IIS site root, `C:\inetpub\wwwroot` and **Office Web Apps / Office Online Server** folders; incrementing series of script pages; `.aspx/.ashx/.asmx` created or changed since `-Since`; `srv.exe` and potato tools; the eSentire ARTEX panel kit (SHA-256 checked); the `WinWatchdog` task.
5. **Live state.** `w3wp.exe` child processes, connections to published ARTEX infrastructure, a `w3wp.exe` connection to the Arc endpoint, `webhook.site` / `nip.io` names in the DNS cache, Microsoft Defender detections (`Behavior:Win64/ArtexAI`, `IISNemes`, `IISMemLeak`, potato tools, web shells).
6. **ARTEX installed on this host.** `artex*.exe` binaries and listeners on ports 8787 / 8788 (ARTEX defaults). This catches unauthorised internal use or a host turned into an attacker console.
7. **Secrets to rotate.** For every IIS application and the .NET root config: explicit `machineKey`, connection string names, secret-like `appSettings` keys, Vault references, and auto-generated key entries of loaded app-pool profiles. **Names only, never values.**

### Log mode (any OS)

`-LogPath` reads IIS W3C logs and NGINX / Apache combined logs, plain or `.gz`:

| Signal | Severity | Source |
|---|---|---|
| User agent `artex-enrich/*` (ARTEX title-grabber for each new web asset) | High | Microsoft; present in ARTEX source (`artex-enrich/1.0`) |
| User agent `norma/*` (ARTEX agents' web-fetch tool) | High | Microsoft; present in a maintained fork (`norma/0.4`) |
| User agent containing `(ARTEX)` or starting `artex-` | High | ReversingLabs, ARTEX source |
| User agent `spa-api-recon` (AntiFox, an ARTEX derivative) | Medium | ReversingLabs |
| Request from the ARTEX panel address `179.43.140.215` | High | eSentire |
| Successful request to `sh.aspx` and similar short shell names | High | Microsoft |
| `artex-NNNN` or `ARTEX-P5` style marker in the URL | High | Microsoft, eSentire |
| 100+ distinct paths and 50+ 4xx from one client in one minute | Medium | Microsoft (Sentinel hunting threshold) |

Microsoft notes that ARTEX user agents change often, and that ARTEX also uses ordinary agents (curl, python-requests, Go-http-client, HeadlessChrome). Those ordinary agents are **not** flagged on their own.

### Offline mode (any OS)

`-ProcessEventsCsv` analyses process events exported from an EDR or SIEM. Recognised columns: `TimeCreated` / `Timestamp` / `UtcTime`, `ParentImage` / `ParentProcessName` / `InitiatingProcessFileName`, `Image` / `NewProcessName` / `FileName`, `CommandLine` / `ProcessCommandLine` / `ScriptBlockText`. A Microsoft Defender advanced-hunting export of `DeviceProcessEvents` works as is.

## ▶️ Run it

On the Windows server, in an elevated PowerShell:

```powershell
# Full host check (also scans the IIS log folder)
powershell -ExecutionPolicy Bypass -File .\ARTEX-Hunt.ps1

# Save JSON + CSV for the ticket
powershell -ExecutionPolicy Bypass -File .\ARTEX-Hunt.ps1 -OutDir C:\IR\artexhunt

# Longer hunt window
.\ARTEX-Hunt.ps1 -Since 2026-12-01
```

On an analyst machine (Windows, Linux or macOS with PowerShell 7):

```powershell
pwsh ./ARTEX-Hunt.ps1 -LogPath ./WEB01-logs -ProcessEventsCsv ./WEB01-process-events.csv -Json > WEB01.json
```

| Parameter | Meaning |
|---|---|
| `-Since` | Start of the hunt window (default `2026-12-09`) |
| `-LogPath` | Folders or files with web logs. On Windows the IIS log folder is added automatically |
| `-NoIisLogs` | Do not add the IIS log folder automatically |
| `-ProcessEventsCsv` | Process events exported from an EDR / SIEM |
| `-SkipHost` | Skip host checks (implied on non-Windows) |
| `-Json` | JSON to stdout |
| `-OutDir` | Also save `<host>_artexhunt_<time>.json` and `.csv` |
| `-MaxFiles`, `-MaxLogLines` | Safety limits for very large servers |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | No ARTEX indicators in the data checked, and the server is patched |
| 1 | No indicators, but the server is vulnerable, needs a restart, or has no fix (Server 2012) |
| 2 | Suspicious: medium findings to review |
| 3 | ARTEX or compromise indicators found: isolate the server and follow advisory section 6 |
| 4 | Undetermined: not elevated, patch state unreadable, or nothing to analyse |

## 🧭 What to do with the result

- **Exit 3:** isolate the server from the network (do not just restart it), preserve memory, event logs and IIS logs, then follow the advisory's incident steps. Rotate everything in "Secrets to rotate" **after** patching, and deploy the same new machine key pair to every node of a web farm.
- **"Machine keys and application secrets must be treated as stolen":** even with no other finding, the server was unpatched while attacks were running. Rotate the machine keys, connection-string passwords, API keys and Vault tokens it holds.
- **No process events:** if neither Sysmon nor 4688 command-line auditing was on, the activity rules have nothing to read. Export process events from your EDR and re-run with `-ProcessEventsCsv`.
- Reports can contain attacker command lines, which may include credentials the attacker typed. Handle them as sensitive.

## 🚫 What the tool does and does not do

- Reads the registry, files, event logs, process list, TCP table, DNS cache and Defender status. Nothing else.
- Never reads or prints secret **values**: machine keys, connection strings and settings are listed by name.
- Does not send any network request, test payload or exploit.
- Indicators come from public reports; ARTEX markers and user agents change. **No finding does not prove a server is clean.**

## 🧪 Tests

```powershell
pwsh ./tests/run-tests.ps1     # PowerShell 7, any OS
powershell .\tests\run-tests.ps1   # Windows PowerShell 5.1
```

143 tests cover patch decisions, every command rule, sequence rules and thresholds, secrets inventory (and that no value leaks into output), W3C / combined / gzip log parsing, scan-burst detection, verdicts and end-to-end runs. Fixtures are synthetic and contain no exploit code or real secrets.

## 📚 Sources

- Microsoft Threat Intelligence, 11 Dec 2026: *Critical ASP.NET and IIS vulnerabilities: exploitation, mitigation and Microsoft Defender guidance*
- Microsoft Threat Intelligence, 25 Nov 2026: *What defenders need to know about ARTEX, the agentic AI framework threat actors abuse*
- Microsoft Security, 11 Dec 2026: *Beyond patching: protecting your business against AI-enabled attacks like ARTEX*
- eSentire: *IIS it over yet? Tracking NemesIIS exploitation and post-compromise activity*
- Bitdefender: *NemesIIS: AI agents join edge exploitation playbook in four hours*
- Sophos: *NemesIIS (CVE-2026-142748) exploitation targets ASP.NET machine keys*
- Huntress: *NemesIIS exploitation of IIS / ASP.NET*
- ReversingLabs: *Threat researcher's notebook: detection strategies for ARTEX and related forks*
- Microsoft Learn: *Authenticate against Azure resources with Azure Arc-enabled servers* (endpoint `localhost:40342`)
- ARTEX source: backup of Autumn-27/ARTEX v0.3.15 (`enrich/enrich.go`: `artex-enrich/1.0`; Dockerfile: ports 8787/8788) and the BaaRai/Norma fork (`tool/webfetch.go`: `norma/0.4`), read by Vairav on 13 Dec 2026
- The Hacker News, 12 Dec 2026: *NemesIIS hackers use ARTEX AI to hunt for ASP.NET keys that could preserve post-patch access*

## 📄 Licence

MIT. Vairav Cyber Threat Intelligence Team, Vairav Technology Security Pvt. Ltd.
