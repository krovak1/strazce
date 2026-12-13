# Strážce – Internet Security for Linux

*English · [Česky](README.cs.md)*

A modern antivirus with an ESET-style interface, built on the **ClamAV** engine. Designed for everyday users:
everything important is set up with one click, while under the hood it uses practically everything ClamAV can do.
Available in **English** and **Czech**.

## Features

| Area | What it does |
|---|---|
| **Overview** | Protection status (green/orange/red), recommended steps with *Fix* and *Fix all*, security score, statistics and a threat chart |
| **Scans** | Smart, full (optionally with administrator rights), custom folder/disk, removable media, drag & drop. Progress with speed and ETA, pause, stop, background scanning |
| **Real-time protection** | Folder watching (inotify) → instant scanning via `clamd` (file descriptor passing). Limited batch mode without clamd. Pause for 10 min / 1 h / 4 h / until restart |
| **System protection** | `clamonacc` (fanotify) – blocks opening an infected file for all programs, with one switch |
| **Updates** | `freshclam` with readable progress, automatic database updates (12× a day), database overview |
| **Quarantine** | Encrypted storage, restore (optionally allow), restore elsewhere, submit for analysis, delete. Works for system files too |
| **Exceptions** | Allowed files via `.sfp` (SHA-256), ignored detections via `.ign2`, excluded folders and extensions |
| **Custom detections** | Mark a file as malicious (`.hsb`), import third-party databases and **YARA** rules, also for clamd |
| **Protection levels** | Standard / Elevated / Maximum → PUA, heuristics, macros, encrypted archives, broken executables, phishing, fuzzy image hashes… Advanced: file types, bytecode, allmatch, limits |
| **Scheduler** | systemd `--user` timer (daily/weekly, smart/full), missed scans are caught up |
| **USB** | Asks or scans automatically when a USB drive is connected |
| **Tools** | Protection test (EICAR – scan and real-time), sample submission to Cisco Talos (`clamsubmit`), diagnostics (`clamconf`, `clamd STATS`) |
| **Firewall & network** | firewalld for everyday users: *Home / Work / Public network* profiles per Wi-Fi, a prompt when joining a new network, clear switches for apps and services (sharing, printers, KDE Connect, DLNA, Steam…), list of listening programs, shelter mode, blocked-attempt statistics |
| **Secure DNS** | AdGuard DNS (ad blocking), DNS4EU, Quad9, Cloudflare, CZ.NIC ODVR, Google – encrypted DNS-over-TLS, automatic rollback when DNS does not work on the network |
| **Privacy** | Notification when an app turns on the camera or microphone, access history, one-click camera off, microphone mute |
| **Security** | Score 0–100 with a *Fix* button: system updates, automatic updates, Secure Boot, disk encryption, SSH server, screen lock… |
| **Antispyware** | Autostart, services, cron, `.bashrc` (fake `sudo`), LD_PRELOAD, processes from /tmp, kernel-thread masquerading, keyloggers, SUID files, /etc/hosts, SSH keys; deep check as root + rkhunter |
| **Integration** | **Dolphin** context menu (scan / quarantine / allow / mark as malicious), Nemo action, tray icon, autostart, notifications |

## Language

The interface is in English and Czech. The language follows your system (Czech and Slovak → Czech, everything else → English)
and can be changed in Settings → General → Jazyk / Language, or with `STRAZCE_LANG=cs|en`.

## Memory

ClamAV keeps its virus database (~8.7 million signatures) in memory, so the `clamd` service permanently uses about 1–1.3 GB.
Strážce uses it as efficiently as possible:

- scans and real-time protection share one database in `clamd` (no second copy for `clamscan`),
- `ConcurrentDatabaseReload no` – memory does not double during updates,
- **Memory-saving mode** (Protection) turns `clamd` off → ~100 MB when idle; scans then start by loading the database and real-time protection works in batches.

## Installation

```bash
./install.sh            # installs dependencies and Strážce (Fedora, Debian/Ubuntu/Neon, Arch/Manjaro)
```

or a package from GitHub Releases (`.rpm`, `.deb`, `.pkg.tar.zst`).

On first start a wizard asks for your password once and then installs/configures `clamd`, downloads the database,
turns on automatic updates and real-time protection (on Fedora it also sets the SELinux boolean).

## Command line

```
strazce                       # window
strazce --tray                # tray icon only (autostart)
strazce --scan smart|full     # start a scan
strazce --scan-path PATHS…    # scan files/folders (used by Dolphin)
strazce --headless --scan smart   # no window, for the scheduler
strazce --update              # update the database
```

## Architecture

- `strazce_app/clamav.py` – installation detection, CVD headers, clamd client (PING/VERSION/STATS/RELOAD/FILDES/INSTREAM), settings → `clamscan` options
- `strazce_app/scanner.py` – file collection, `clamscan --file-list` / clamd with progress, pause, cancel
- `strazce_app/realtime.py` – watchdog/inotify + debounce + queue → clamd
- `strazce_app/firewall.py`, `dns.py`, `privacy.py`, `security.py`, `spyware.py` – Internet Security modules
- `strazce_app/i18n.py` + `strazce_app/locale/en.py` – localization (Czech source texts, English catalog)
- `helper/strazce-helper` – the only privileged script (pkexec + polkit `auth_admin_keep`), fixed and validated operations only
- `strazce_app/ui/` – PyQt6 interface with custom widgets

User data: `~/.config/strazce/`, `~/.local/share/strazce/` (quarantine, custom signatures, log).

User manual: [English](docs/Strazce-manual.pdf) · [Česky](docs/Strazce-prirucka.pdf)

License: GPL-3.0-or-later
