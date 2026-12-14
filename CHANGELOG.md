# Changelog

## 1.0.0 - 13 December 2026

- First release, companion to Vairav advisory VTS-SA-2026-1213-NEMESIISARTEX.
- Host mode: NemesIIS (.NET) and CVE-2026-105519 (IIS out-of-band) patch state, restart state, exposure window
  and key-rotation flag; ARTEX command rules over Sysmon 1 / Security 4688 / PowerShell 4104; machine-pace burst,
  w3wp -> vbc -> cmd chain and secret-sweep sequence rules; web-shell and staging-file sweep including Office Web
  Apps roots; eSentire ARTEX panel kit (hash-checked); live w3wp children, IOC connections, Arc endpoint use from
  w3wp, DNS cache; Defender detections; ARTEX console on the host; secrets-to-rotate list (names only).
- Log mode: IIS W3C and NGINX/Apache combined logs (plain or .gz): ARTEX user agents, ARTEX panel address,
  web-shell hits, ARTEX markers in requests, machine-speed scanning bursts.
- Offline mode: `-ProcessEventsCsv` for Sysmon, Security 4688 or Defender advanced-hunting exports.
- 143 offline tests. Tested on Linux PowerShell 7.5 only; the Windows host checks have not yet run on Windows.
