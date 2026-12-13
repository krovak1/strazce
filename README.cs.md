# Strážce – Internet Security pro Linux

*[English](README.md) · Česky*

Moderní antivirus s rozhraním ve stylu ESET, postavený na jádře **ClamAV**. Je navržený pro běžné uživatele:
všechno důležité se nastaví jedním klikem, ale pod kapotou využívá prakticky všechno, co ClamAV umí.

## Co umí

| Oblast | Funkce |
|---|---|
| **Přehled** | Stav ochrany (zelená/oranžová/červená), doporučené kroky s tlačítkem *Opravit* a *Opravit vše*, statistiky a graf hrozeb |
| **Kontrola** | Chytrá, úplná (volitelně s právy správce), vlastní složka, výměnná média, přetažení souborů. Průběh s rychlostí a odhadem času, pauza, zastavení, kontrola na pozadí |
| **Ochrana v reálném čase** | Sledování složek (inotify) → okamžitá kontrola přes `clamd` (předání deskriptoru souboru). Bez clamd omezený dávkový režim. Pozastavení na 10 min / 1 h / 4 h / do restartu |
| **Systémová ochrana** | `clamonacc` (fanotify) – blokuje otevření infikovaného souboru pro všechny programy, jedním přepínačem |
| **Aktualizace** | `freshclam` jedním klikem s čitelným průběhem, zapnutí automatických aktualizací (12× denně), přehled databází. Aktualizace samotného programu z GitHub Releases |
| **Karanténa** | Šifrované uložení, obnovení (i s povolením), obnovení jinam, odeslání k analýze, mazání. Funguje i pro systémové soubory |
| **Výjimky** | Povolené soubory přes `.sfp` (SHA-256), ignorované detekce přes `.ign2`, vyloučené složky a přípony |
| **Vlastní detekce** | Označení souboru jako škodlivého (`.hsb`), import databází třetích stran a pravidel **YARA**, aktivace i pro clamd |
| **Úrovně ochrany** | Standardní / Zvýšená / Maximální → PUA, heuristika, makra, šifrované archivy, poškozené programy, phishing, fuzzy hash obrázků… Pokročilé: všechny typy souborů, bytecode, allmatch, limity |
| **Plánovač** | systemd `--user` timer (denně/týdně, chytrá/úplná), zmeškané kontroly se dohánějí |
| **USB** | Po připojení flashky se zeptá nebo rovnou zkontroluje |
| **Nástroje** | Test ochrany (EICAR – kontrola i real-time), odeslání vzorku Cisco Talos (`clamsubmit`), diagnostika (`clamconf`, `clamd STATS`) |
| **Firewall a síť** | firewalld pro běžné uživatele: profily *Domácí / Pracovní / Veřejná síť* podle Wi-Fi, dotaz při připojení k nové síti, srozumitelné přepínače aplikací a služeb (sdílení, tiskárny, KDE Connect, DLNA, Steam…), přehled programů čekajících na spojení, režim úkrytu, statistika zablokovaných pokusů |
| **Bezpečné DNS** | AdGuard DNS (blokování reklam), DNS4EU, Quad9, Cloudflare, CZ.NIC ODVR, Google – šifrované DNS-over-TLS, automatický návrat, když DNS v síti nefunguje |
| **Soukromí** | Upozornění, když aplikace zapne kameru nebo mikrofon, historie přístupů, vypnutí kamery jedním klikem, ztlumení mikrofonu |
| **Zabezpečení** | Skóre 0–100 s tlačítkem *Opravit*: aktualizace systému, automatické aktualizace, Secure Boot, šifrování disku, SSH server, zamykání obrazovky… |
| **Antispyware** | Autostart, služby, cron, `.bashrc` (podvržené `sudo`), LD_PRELOAD, procesy z /tmp, maskování za jádro, keyloggery, SUID soubory, /etc/hosts, SSH klíče; hloubková kontrola jako root + rkhunter |
| **Integrace** | Kontextová nabídka v **Dolphinu** (zkontrolovat / do karantény / povolit / označit jako škodlivé), Nemo akce, ikona v liště, autostart, oznámení |

## Paměť

ClamAV drží virovou databázi (~8,7 mil. signatur) v paměti – služba `clamd` proto trvale zabírá zhruba 1–1,3 GB.
Strážce ji využívá co nejúsporněji:

- kontroly i ochrana v reálném čase sdílejí jednu databázi v `clamd` (žádná druhá kopie pro `clamscan`),
- `ConcurrentDatabaseReload no` – při aktualizaci se paměť nezdvojnásobí,
- **Úsporný režim paměti** (Ochrana) vypne `clamd` → v klidu ~100 MB; kontroly pak začínají načtením databáze a ochrana v reálném čase pracuje v dávkách.

## Instalace

```bash
./install.sh            # doinstaluje závislosti a Strážce (Fedora, Debian/Ubuntu/Neon, Arch/Manjaro)
```

nebo balíček z GitHub Releases (`.rpm`, `.deb`, `.pkg.tar.zst`).

Při prvním spuštění se otevře průvodce, který po zadání hesla sám nainstaluje/nastaví `clamd`, stáhne databázi,
zapne automatické aktualizace a ochranu v reálném čase (na Fedoře nastaví i SELinux boolean).

## Sestavení

```bash
./build.sh                     # dist/: tar.gz, .deb (+ .rpm / Arch, pokud jsou nástroje)
./"nahraj na git.sh"           # push na GitHub
./"nahraj na git.sh" release   # push + tag → GitHub Actions sestaví RPM, DEB a Arch do Releases
```

Na Windows: `nahraj na git.bat` (případně `build.bat` přes WSL).

## Příkazová řádka

```
strazce                       # okno
strazce --tray                # jen ikona v liště (autostart)
strazce --scan smart|full     # spustí kontrolu
strazce --scan-path CESTY…    # zkontroluje soubory/složky (používá Dolphin)
strazce --headless --scan smart   # bez okna, pro plánovač
strazce --update              # aktualizace databáze
```

## Jazyk

Rozhraní je česky a anglicky. Jazyk se volí automaticky podle systému (čeština a slovenština → česky, jinak anglicky), změnit ho jde v Nastavení → Obecné → Jazyk / Language nebo proměnnou `STRAZCE_LANG=cs|en`.

## Architektura

- `strazce_app/clamav.py` – zjištění instalace, čtení hlaviček CVD, klient clamd (PING/VERSION/STATS/RELOAD/FILDES/INSTREAM), převod nastavení na přepínače `clamscan`
- `strazce_app/scanner.py` – sběr souborů, `clamscan --file-list` s průběhem, pauza (SIGSTOP), zrušení
- `strazce_app/realtime.py` – watchdog/inotify + debounce + fronta → clamd
- `strazce_app/quarantine.py`, `signatures.py`, `database.py` (SQLite protokol), `updater.py`, `system.py`
- `helper/strazce-helper` – jediný privilegovaný skript (pkexec + polkit `auth_admin_keep`), jen pevně dané a validované operace
- `strazce_app/ui/` – PyQt6 rozhraní, vlastní widgety (animovaný štít, kruhový průběh, přepínače)

Uživatelská data: `~/.config/strazce/`, `~/.local/share/strazce/` (karanténa, vlastní signatury, protokol).

Podrobná uživatelská příručka: [česky](docs/Strazce-prirucka.pdf) · [English](docs/Strazce-manual.pdf)

Licence: GPL-3.0-or-later
