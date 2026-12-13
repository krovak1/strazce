"""English translation of Strážce. Keys are the Czech source texts (see strazce_app/i18n.py)."""
# flake8: noqa

PLURALS = {
    'soubor|soubory|souborů': ('file', 'files'),
    'položka|položky|položek': ('item', 'items'),
    'hrozba|hrozby|hrozeb': ('threat', 'threats'),
    'nález|nálezy|nálezů': ('finding', 'findings'),
    'věc|věci|věcí': ('thing', 'things'),
    'pokus|pokusy|pokusů': ('attempt', 'attempts'),
}

MESSAGES = {
    'Strážce – antivirus pro Linux (ClamAV)':
        'Strážce – antivirus for Linux (ClamAV)',
    'spustit skrytě v systémové liště':
        'start hidden in the system tray',
    'spustit kontrolu':
        'start a scan',
    'zkontrolovat soubory/složky':
        'scan files/folders',
    'přesunout soubory do karantény':
        'move files to quarantine',
    'povolit soubory (falešný poplach)':
        'allow files (false positive)',
    'označit soubory jako škodlivé':
        'mark files as malicious',
    'aktualizovat virovou databázi':
        'update the virus database',
    'bez okna (pro plánovač): kontrola a konec':
        'no window (for the scheduler): scan and exit',
    'Chybí PyQt6 – nainstalujte balíček python3-pyqt6.':
        'PyQt6 is missing – install the python3-pyqt6 package.',
    'Strážce doinstalovává potřebné součásti (':
        'Strážce is installing required components (',
    'Hlavní databáze':
        'Main database',
    'Denní aktualizace':
        'Daily updates',
    'Bytecode (chytré detekce)':
        'Bytecode (smart detections)',
    'Nainstalujte balíčky ClamAV (clamav, clamd, freshclam) z vaší distribuce.':
        'Install the ClamAV packages (clamav, clamd, freshclam) from your distribution.',
    'Škodlivý kód':
        'Malicious code',
    'clamd neodpovídá':
        'clamd is not responding',
    'dokumenty':
        'documents',
    'více systémů':
        'multiple systems',
    'obrázky':
        'images',
    'archivy':
        'archives',
    'Trojský kůň':
        'Trojan horse',
    'Červ':
        'Worm',
    'Ransomware (vyděračský)':
        'Ransomware (extortion)',
    'Stahovač škodlivého kódu':
        'Malware downloader',
    'Exploit (zneužití chyby)':
        'Exploit (abuses a vulnerability)',
    'Phishing (podvodná stránka/e-mail)':
        'Phishing (fraudulent page/e-mail)',
    'Spyware (sledování)':
        'Spyware (tracking)',
    'Zadní vrátka':
        'Backdoor',
    'Těžař kryptoměn':
        'Cryptocurrency miner',
    'Škodlivý software':
        'Malicious software',
    'Podezřele zabalený program':
        'Suspiciously packed program',
    'Keylogger (zaznamenávání kláves)':
        'Keylogger (records keystrokes)',
    'Nástroj':
        'Tool',
    'Testovací soubor (neškodný)':
        'Test file (harmless)',
    'Makro':
        'Macro',
    'Vtip (neškodný)':
        'Joke (harmless)',
    'Krádež údajů':
        'Data theft',
    'Potenciálně nechtěná aplikace':
        'Potentially unwanted application',
    'Šifrovaný soubor – nelze zkontrolovat obsah':
        'Encrypted file – contents cannot be checked',
    'Dokument obsahuje makra':
        'Document contains macros',
    'Poškozený spustitelný soubor':
        'Damaged executable',
    'Soubor překročil limity kontroly':
        'File exceeded scan limits',
    'Podezření na phishing':
        'Suspected phishing',
    'Heuristická detekce (podezřelé chování)':
        'Heuristic detection (suspicious behaviour)',
    'Testovací soubor EICAR (neškodný)':
        'EICAR test file (harmless)',
    'clamd není nakonfigurován':
        'clamd is not configured',
    'clamd neodpověděl včas':
        'clamd did not respond in time',
    'Třetí strana: {name}':
        'Third party: {name}',
    'Standardní':
        'Standard',
    'Viry, trojské koně, phishing. Nejméně falešných poplachů.':
        'Viruses, trojans, phishing. Fewest false alarms.',
    'Zvýšená':
        'Elevated',
    'Navíc potenciálně nechtěné aplikace (adware, toolbary) a dokumenty s makry.':
        'Also potentially unwanted applications (adware, toolbars) and documents with macros.',
    'Maximální':
        'Maximum',
    'Paranoidní režim: hlásí i šifrované archivy, poškozené programy a soubory, které nešly celé zkontrolovat.':
        'Paranoid mode: also reports encrypted archives, damaged programs and files that could not be fully scanned.',
    'Automaticky (od poskytovatele internetu)':
        'Automatic (from your internet provider)',
    'Výchozí':
        'Default',
    'DNS server z routeru. Bez filtrování a bez šifrování.':
        'DNS server from your router. No filtering and no encryption.',
    'Blokování reklam':
        'Ad blocking',
    'Blokuje reklamy, sledovací skripty a podvodné stránky ve všech aplikacích.':
        'Blocks ads, tracking scripts and scam sites in all applications.',
    'DNS4EU – blokování reklam':
        'DNS4EU – ad blocking',
    'Evropský DNS (provozuje česká firma Whalebone). Blokuje reklamy, malware a phishing.':
        'European DNS (run by the Czech company Whalebone). Blocks ads, malware and phishing.',
    'AdGuard DNS – rodinná ochrana':
        'AdGuard DNS – family protection',
    'Jako AdGuard DNS, navíc blokuje stránky pro dospělé a vynucuje bezpečné vyhledávání.':
        'Like AdGuard DNS, plus blocks adult sites and enforces safe search.',
    'AdGuard DNS – bez filtrování':
        'AdGuard DNS – no filtering',
    'Rychlé a soukromé':
        'Fast and private',
    'Šifrované DNS bez blokování.':
        'Encrypted DNS without blocking.',
    'Ochrana před malwarem':
        'Malware protection',
    'Švýcarská nezisková služba. Blokuje škodlivé a phishingové domény, neukládá IP adresy.':
        'Swiss non-profit service. Blocks malicious and phishing domains, does not log IP addresses.',
    'DNS4EU – ochranný':
        'DNS4EU – protective',
    'Evropský DNS financovaný EU. Blokuje škodlivé a podvodné stránky, IP adresy anonymizuje.':
        'EU-funded European DNS. Blocks malicious and scam sites, anonymises IP addresses.',
    'Cloudflare – ochrana před malwarem':
        'Cloudflare – malware protection',
    'Velmi rychlé, blokuje škodlivé domény.':
        'Very fast, blocks malicious domains.',
    'Cloudflare – rodinná ochrana':
        'Cloudflare – family protection',
    'Blokuje škodlivé domény a obsah pro dospělé.':
        'Blocks malicious domains and adult content.',
    'Jedno z nejrychlejších DNS na světě, bez filtrování.':
        'One of the fastest DNS services in the world, no filtering.',
    'Český otevřený DNS od správce domény .cz, s ověřováním DNSSEC.':
        'Czech open DNS from the .cz domain registry, with DNSSEC validation.',
    'Spolehlivé a rychlé DNS od Googlu, bez filtrování.':
        'Reliable and fast DNS from Google, no filtering.',
    'Domácí síť':
        'Home network',
    'Doma nebo u známých. Fungují sdílené složky, tiskárny a propojení s telefonem.':
        'At home or with friends. Shared folders, printers and phone pairing work.',
    'Pracovní síť':
        'Work network',
    'V práci nebo ve škole. Tiskárny fungují, sdílení je omezené.':
        'At work or school. Printers work, sharing is limited.',
    'Veřejná síť':
        'Public network',
    'Kavárna, hotel, letiště, vlak. Počítač je pro ostatní v síti neviditelný.':
        'Café, hotel, airport, train. Your computer is invisible to others on the network.',
    'Sdílení souborů (Samba / Windows síť)':
        'File sharing (Samba / Windows network)',
    'Ostatní počítače v síti mohou otevřít vaše sdílené složky.':
        'Other computers on the network can open your shared folders.',
    'Tiskárny a skenery v síti':
        'Network printers and scanners',
    'Vyhledání síťových tiskáren a skenerů.':
        'Discovery of network printers and scanners.',
    'Propojení s telefonem (KDE Connect / GSConnect)':
        'Phone pairing (KDE Connect / GSConnect)',
    'Přenos souborů, oznámení a schránky mezi telefonem a počítačem.':
        'Transfer files, notifications and clipboard between your phone and computer.',
    'Mediální server (DLNA, Jellyfin, Plex)':
        'Media server (DLNA, Jellyfin, Plex)',
    'Televize a přehrávače v síti mohou přehrávat vaše filmy a hudbu.':
        'TVs and players on the network can play your films and music.',
    'Steam – streamování her a přenosy v síti':
        'Steam – game streaming and local transfers',
    'Remote Play a rychlé kopírování her mezi počítači doma.':
        'Remote Play and fast game copying between computers at home.',
    'Synchronizace souborů (Syncthing)':
        'File synchronisation (Syncthing)',
    'Synchronizace složek mezi vašimi zařízeními.':
        'Folder synchronisation between your devices.',
    'Vzdálená plocha (RDP / VNC)':
        'Remote desktop (RDP / VNC)',
    'Ovládání tohoto počítače na dálku z jiného zařízení.':
        'Control this computer remotely from another device.',
    'Vzdálený terminál (SSH)':
        'Remote terminal (SSH)',
    'Přihlášení do příkazové řádky z jiného počítače. Běžný uživatel ho nepotřebuje.':
        "Command-line login from another computer. Regular users don't need it.",
    'Webový server':
        'Web server',
    'Webové stránky nebo aplikace běžící na tomto počítači.':
        'Websites or applications running on this computer.',
    'Herní server Minecraft':
        'Minecraft game server',
    'Hraní s ostatními na serveru spuštěném na tomto počítači.':
        'Play with others on a server running on this computer.',
    'karanténa':
        'quarantined',
    'Soubor už neexistuje':
        'The file no longer exists',
    'Položka nenalezena':
        'Item not found',
    'Přesunuto do karantény: {v0}':
        'Moved to quarantine: {v0}',
    'Poškozený soubor karantény':
        'Damaged quarantine file',
    'Obnoveno z karantény: {name}':
        'Restored from quarantine: {name}',
    'Trvale smazáno z karantény: {name}':
        'Permanently deleted from quarantine: {name}',
    'Nedostatečná oprávnění: ':
        'Insufficient permissions: ',
    'Obnovení selhalo ({e}). Zkuste obnovit do jiné složky.':
        'Restore failed ({e}). Try restoring to a different folder.',
    'Soubor nelze odstranit: ':
        'Cannot delete the file: ',
    'Vypnuto':
        'Off',
    'Chybí knihovna watchdog (python3-watchdog)':
        'The watchdog library is missing (python3-watchdog)',
    'Nejsou nastavené žádné sledované složky':
        'No watched folders are set',
    'Aktivní – okamžitá kontrola přes clamd':
        'Active – instant scanning via clamd',
    'Omezený režim – služba clamd neběží':
        'Limited mode – the clamd service is not running',
    'clamd odmítá soubory: ':
        'clamd refuses files: ',
    'clamd nedokáže kontrolovat soubory – používám clamscan':
        'clamd cannot scan files – using clamscan',
    'Zpracování nálezu selhalo':
        'Processing a detection failed',
    'Chyba ochrany v reálném čase':
        'Real-time protection error',
    'Zpracování nálezu selhalo: {e}':
        'Processing a detection failed: {e}',
    'clamscan skončil s kódem {returncode}: {v0}':
        'clamscan exited with code {returncode}: {v0}',
    'Nelze sledovat {p}':
        'Cannot watch {p}',
    'Ochrana v reálném čase: režim {mode}':
        'Real-time protection: mode {mode}',
    'Chytrá kontrola':
        'Smart scan',
    'Úplná kontrola počítače':
        'Full computer scan',
    'Vlastní kontrola':
        'Custom scan',
    'Kontrola výměnného média':
        'Removable media scan',
    'Kontrola souborů':
        'File scan',
    'ClamAV (clamscan) není nainstalován':
        'ClamAV (clamscan) is not installed',
    'Strážce: nalezeny hrozby':
        'Strážce: threats found',
    'Strážce: kontrola dokončena':
        'Strážce: scan finished',
    'Zkontrolováno: {files_done}, hrozby: {n}, stav: {status}':
        'Scanned: {files_done}, threats: {n}, status: {status}',
    'jen zaznamenáno':
        'logged only',
    '{p}: clamd ani clamscan soubor nezkontroloval':
        '{p}: neither clamd nor clamscan scanned the file',
    '{kind_label} zrušena':
        '{kind_label} cancelled',
    'Zkontrolováno {files_done} souborů':
        'Scanned {files_done} files',
    '{n} nálezů, {n2} přesunuto do karantény.':
        '{n} detections, {n2} moved to quarantine.',
    '{n} nálezů – otevřete Strážce.':
        '{n} detections – open Strážce.',
    'Bez hrozeb ({files_done} souborů).':
        'No threats ({files_done} files).',
    '{kind_label}: nalezeno hrozeb {n}':
        '{kind_label}: {n} threats found',
    'clamscan skončil s chybou {rc}':
        'clamscan exited with error {rc}',
    '{kind_label}: bez hrozeb':
        '{kind_label}: no threats',
    'Zkontrolováno {files_done} souborů za {v0} min {v1} s':
        'Scanned {files_done} files in {v0} min {v1} s',
    'Antivirová ochrana':
        'Antivirus protection',
    'Zobrazit':
        'Show',
    'Zapnout':
        'Turn on',
    'Automatické aktualizace systému':
        'Automatic system updates',
    'Vzdálený přístup (SSH server)':
        'Remote access (SSH server)',
    'Vypnout':
        'Turn off',
    'Hlídání kamery a mikrofonu':
        'Camera and microphone monitoring',
    'Bezpečné DNS':
        'Secure DNS',
    'Vybrat':
        'Choose',
    'Kontrola spywaru a rootkitů':
        'Spyware and rootkit check',
    'Zkontrolovat':
        'Check',
    'Databáze je aktuální a ochrana v reálném čase běží.':
        'The database is up to date and real-time protection is running.',
    'Ochrana není kompletní – viz Přehled.':
        'Protection is incomplete – see Overview.',
    'Firewall chrání počítač před nevyžádanými spojeními.':
        'The firewall protects your computer from unwanted connections.',
    'Profil aktuální sítě':
        'Current network profile',
    'Nastavit':
        'Set up',
    'Bezpečnostní aktualizace':
        'Security updates',
    'Stav aktualizací nelze zjistit – aktualizujte systém pravidelně.':
        'Update status cannot be determined – update your system regularly.',
    'Nainstalovat':
        'Install',
    'Bezpečnostní opravy se instalují samy.':
        'Security fixes install automatically.',
    'Opravy systému se neinstalují automaticky.':
        'System fixes are not installed automatically.',
    'Zabezpečené spouštění (Secure Boot)':
        'Secure Boot',
    'Šifrování disku':
        'Disk encryption',
    'SSH server neběží.':
        'The SSH server is not running.',
    'Na počítači běží SSH server – pokud se k němu nepřipojujete na dálku, vypněte ho.':
        "An SSH server is running on this computer – if you don't connect to it remotely, turn it off.",
    'Automatické zamykání obrazovky':
        'Automatic screen lock',
    'Dostanete upozornění, když aplikace zapne kameru nebo mikrofon.':
        "You'll be notified when an application turns on the camera or microphone.",
    'Hlídání je vypnuté.':
        'Monitoring is off.',
    'DNS od poskytovatele neblokuje podvodné stránky ani reklamy.':
        "Your provider's DNS doesn't block scam sites or ads.",
    'Kontrola ještě neproběhla.':
        'No check has been run yet.',
    'Firewall je vypnutý.':
        'The firewall is off.',
    'Firewall není nainstalovaný.':
        'The firewall is not installed.',
    'Všechny sítě mají nastavený profil.':
        'All networks have a profile set.',
    'Nezabezpečená Wi-Fi':
        'Unsecured Wi-Fi',
    'Systém je aktuální.':
        'The system is up to date.',
    'Při startu se ověřuje, že systém nikdo nepodvrhl.':
        'Every boot verifies that the system has not been tampered with.',
    'Secure Boot je vypnutý. Zapíná se v nastavení UEFI (BIOS) počítače.':
        "Secure Boot is off. It is enabled in your computer's UEFI (BIOS) settings.",
    'Data jsou při ztrátě nebo krádeži počítače chráněná.':
        'Your data is protected if the computer is lost or stolen.',
    'Disk není šifrovaný – při krádeži notebooku lze data přečíst. Šifrování se zapíná při instalaci systému.':
        'The disk is not encrypted – if your laptop is stolen, the data can be read. Encryption is enabled when installing the system.',
    'Obrazovka se při nečinnosti zamkne.':
        'The screen locks when idle.',
    'Obrazovka se sama nezamyká.':
        'The screen does not lock automatically.',
    'Žádné nálezy.':
        'No findings.',
    'Používáte {v0}.':
        'You are using {v0}.',
    'Síť „{v0}“ nemá určený profil (Domácí / Veřejná).':
        'Network “{v0}” has no profile assigned (Home / Public).',
    'Síť „{v0}“ není šifrovaná – ostatní mohou vidět váš provoz. Používejte jen HTTPS stránky.':
        'Network “{v0}” is not encrypted – others can see your traffic. Use HTTPS sites only.',
    'Čeká {upd} bezpečnostních aktualizací.':
        '{upd} security updates pending.',
    'Nalezeno {high} podezřelých položek.':
        '{high} suspicious items found.',
    'clamscan nenalezen':
        'clamscan not found',
    'Nepodporovaný typ souboru':
        'Unsupported file type',
    'Vlastní signatury aktivovány i pro systémovou ochranu':
        'Custom signatures also activated for system protection',
    'Soubor povolen: {v0}':
        'File allowed: {v0}',
    'Soubor označen jako škodlivý: {v0}':
        'File marked as malicious: {v0}',
    'ClamAV soubor odmítl: ':
        'ClamAV rejected the file: ',
    'Importována databáze signatur: {v0}':
        'Signature database imported: {v0}',
    'Detekce ignorována: {sig}':
        'Detection ignored: {sig}',
    'Přesměrovaný příkaz sudo – klasický způsob krádeže hesla':
        'Redirected sudo command – a classic way to steal passwords',
    'Podvržená funkce sudo – může krást heslo':
        'Fake sudo function – may steal your password',
    'Příkaz spouštěný po každém příkazu v terminálu odesílá data':
        'A command run after every terminal command sends data out',
    'Podezřelý příkaz při spuštění terminálu':
        'Suspicious command at terminal start',
    'klíč':
        'key',
    '(bez popisu)':
        '(no description)',
    'Spouštění po přihlášení':
        'Startup after login',
    'Služby uživatele (systemd)':
        'User services (systemd)',
    'Plánované úlohy (cron)':
        'Scheduled tasks (cron)',
    'Podvržené knihovny':
        'Injected libraries',
    'Proměnná LD_PRELOAD je nastavená':
        'The LD_PRELOAD variable is set',
    'Soubor /etc/ld.so.preload není prázdný':
        'The file /etc/ld.so.preload is not empty',
    'Odposlech klávesnice':
        'Keyboard eavesdropping',
    'Klíče pro vzdálené přihlášení (SSH)':
        'Remote login keys (SSH)',
    'Jádro systému':
        'System kernel',
    'Načteny moduly mimo distribuci':
        'Modules from outside the distribution are loaded',
    'Typicky ovladač NVIDIA nebo VirtualBox. Pokud takové nepoužíváte, prověřte to.':
        "Typically the NVIDIA or VirtualBox driver. If you don't use those, investigate.",
    'Systémové služby':
        'System services',
    'Podezřelý obsah /etc/rc.local':
        'Suspicious content in /etc/rc.local',
    'Podezřelá plánovaná úloha':
        'Suspicious scheduled task',
    'Vzdálený přístup':
        'Remote access',
    'Do účtu root se lze přihlásit SSH klíčem':
        'The root account accepts SSH key login',
    'Rozšíření prohlížeče':
        'Browser extensions',
    'Kontrola rootkitů (rkhunter)':
        'Rootkit check (rkhunter)',
    'rkhunter hlásí varování':
        'rkhunter reports warnings',
    'Do všech programů se vkládá: {LD_PRELOAD}':
        'Injected into every program: {LD_PRELOAD}',
    'Do všech programů se vkládá: {v0} – typický znak rootkitu.':
        'Injected into every program: {v0} – a typical sign of a rootkit.',
    'Běžící procesy':
        'Running processes',
    'Program čte přímo vstup klávesnice/myši: {comm}':
        'A program reads keyboard/mouse input directly: {comm}',
    '{exe} (PID {pid}). Běžné u ovladačů her a nástrojů pro zkratky, ale stejně se chovají i keyloggery. Pokud program neznáte, ukončete ho.':
        "{exe} (PID {pid}). Common for game controller drivers and shortcut tools, but keyloggers behave the same way. If you don't recognise the program, stop it.",
    'Přesměrování webu':
        'Web redirection',
    'Soubor /etc/hosts posílá známou stránku na jinou adresu – tak fungují podvodné napodobeniny bank a e-mailů.':
        'The /etc/hosts file sends a well-known site to a different address – this is how fake copies of banks and e-mail work.',
    'Práva správce':
        'Administrator rights',
    'Někdo může používat sudo bez hesla':
        'Someone can use sudo without a password',
    'Podezřelý program po přihlášení: {name}':
        'Suspicious program after login: {name}',
    'Spouští: {v0}':
        'Runs: {v0}',
    'Podezřelá služba: {name}':
        'Suspicious service: {name}',
    'Nastavení terminálu':
        'Terminal settings',
    'Nebezpečná oprávnění':
        'Dangerous permissions',
    'zapnuto':
        'enabled',
    'vypnuto':
        'disabled',
    'Podezřelá systémová služba: {v0}':
        'Suspicious system service: {v0}',
    'Program běží z dočasné složky: {comm}':
        'A program is running from a temporary folder: {comm}',
    '{path} (PID {pid}, uživatel {user}). Škodlivý kód se tak často spouští.':
        '{path} (PID {pid}, user {user}). Malicious code is often started this way.',
    'Stránka {n} je přesměrovaná na {ip}':
        'Site {n} is redirected to {ip}',
    'Program běží, ale jeho soubor byl smazán: {comm}':
        'A program is running but its file was deleted: {comm}',
    '{path} (PID {pid}, uživatel {user}). Malware tak zakrývá stopy.':
        '{path} (PID {pid}, user {user}). Malware hides its tracks this way.',
    'Program s právy jiného uživatele: {fn}':
        "A program with another user's rights: {fn}",
    '{p} (vlastník {v0}) – takové soubory v této složce nemají co dělat, slouží k získání práv správce.':
        "{p} (owner {v0}) – such files don't belong in this folder; they are used to gain administrator rights.",
    'Program se maskuje jako jádro systému: {comm}':
        'A program is disguised as a kernel thread: {comm}',
    '{path} (PID {pid}). Skutečná vlákna jádra nemají soubor programu.':
        '{path} (PID {pid}). Real kernel threads have no program file.',
    'Pomocník strazce-helper není nainstalován':
        'The strazce-helper is not installed',
    'Ověření bylo zrušeno':
        'Authentication was cancelled',
    'Chybí pkexec (polkit)':
        'pkexec (polkit) is missing',
    '[Desktop Entry]\nType=Application\nName=Strážce – ochrana\nExec={v0} --tray\nIcon=strazce\nX-GNOME-Autostart-enabled=true\nX-KDE-autostart-after=panel\nNoDisplay=true\n':
        '[Desktop Entry]\nType=Application\nName=Strážce – protection\nExec={v0} --tray\nIcon=strazce\nX-GNOME-Autostart-enabled=true\nX-KDE-autostart-after=panel\nNoDisplay=true\n',
    '✔ Test databáze prošel':
        '✔ Database test passed',
    'Pro tuto distribuci není v release připraven balíček.':
        'No package is available in the release for this distribution.',
    '✔ {v0} je aktuální':
        '✔ {v0} is up to date',
    'Aktualizace aplikace na {version}':
        'Application update to {version}',
    '⬆ {v0} aktualizována na verzi {v1} ({v2:,} signatur)':
        '⬆ {v0} updated to version {v1} ({v2:,} signatures)',
    'Stažení selhalo: {e}':
        'Download failed: {e}',
    'nikdy':
        'never',
    'právě teď':
        'just now',
    'včera':
        'yesterday',
    '%d. %m. %Y':
        '%Y-%m-%d',
    'Jste chráněni':
        'You are protected',
    'Vše funguje, jak má. Nemusíte nic dělat.':
        "Everything works as it should. You don't need to do anything.",
    'Ochrana obnovena':
        'Protection resumed',
    'před {v0} min':
        '{v0} min ago',
    'před {h} h':
        '{h} h ago',
    'před {days} dny':
        '{days} days ago',
    'Zjišťuji stav ochrany…':
        'Checking protection status…',
    'Počítač je ohrožen':
        'Your computer is at risk',
    'Ochrana není kompletní':
        'Protection is incomplete',
    'Vyřešte prosím níže uvedené problémy.':
        'Please resolve the problems below.',
    'Vyžaduje pozornost':
        'Needs attention',
    'Ochrana funguje, ale něco by šlo vylepšit.':
        'Protection works, but something could be improved.',
    'zaznamenáno':
        'logged',
    'Ochrana pozastavena do restartu':
        'Protection paused until restart',
    'Kontrola už běží.':
        'A scan is already running.',
    'Není co kontrolovat.':
        'Nothing to scan.',
    'Antivirové jádro ClamAV není nainstalováno':
        'The ClamAV antivirus engine is not installed',
    'Bez něj Strážce nemůže kontrolovat soubory.':
        'Without it, Strážce cannot scan files.',
    'Chybí virová databáze':
        'The virus database is missing',
    'Stáhněte aktuální databázi signatur.':
        'Download the current signature database.',
    'Stáhnout':
        'Download',
    'Rozhodněte, co s nalezenými soubory udělat.':
        'Decide what to do with the detected files.',
    'Vyřešit':
        'Resolve',
    'Ochrana v reálném čase je vypnutá':
        'Real-time protection is off',
    'Nově stažené soubory se nekontrolují.':
        'Newly downloaded files are not being scanned.',
    'Rychlé jádro nepoužívá vaše aktuální nastavení':
        'The fast engine is not using your current settings',
    'Kontroly zatím běží přes clamscan (pomaleji a s vyšší spotřebou paměti).':
        'Scans currently run via clamscan (slower and with higher memory use).',
    'Použít':
        'Apply',
    'Automatické aktualizace jsou vypnuté':
        'Automatic updates are off',
    'Databáze se nebude sama aktualizovat.':
        'The database will not update by itself.',
    'Ještě neproběhla úplná kontrola počítače':
        'A full computer scan has not been run yet',
    'Doporučujeme ji spustit alespoň jednou.':
        'We recommend running it at least once.',
    'Spustit':
        'Run',
    'Kamera je zapnutá':
        'The camera is on',
    'Mikrofon je zapnutý':
        'The microphone is on',
    'Nastavení použito i pro rychlé jádro clamd':
        'Settings applied to the fast clamd engine as well',
    'Nastavení clamd se nepodařilo použít':
        'The clamd settings could not be applied',
    'Nové hrozby nemusí být rozpoznány.':
        'New threats may not be recognised.',
    'Aktualizovat':
        'Update',
    'Ochrana je dočasně pozastavená':
        'Protection is temporarily paused',
    'Obnovit hned':
        'Resume now',
    'Ke službě clamd nemáte přístup':
        "You don't have access to the clamd service",
    'Služba běží, ale její soket je uzamčený. Jedním klikem to opravíme.':
        "The service is running, but its socket is locked. We'll fix it with one click.",
    'Opravit':
        'Fix',
    'Firewall je vypnutý':
        'The firewall is off',
    'Počítač není chráněný před nevyžádanými spojeními ze sítě.':
        'Your computer is not protected from unwanted network connections.',
    'Hrozba nalezena: {v0}':
        'Threat found: {v0}',
    'Hrozba zablokována: {v1}':
        'Threat blocked: {v1}',
    'Hrozba nalezena: {v1}':
        'Threat found: {v1}',
    'Ochrana pozastavena na {minutes} min':
        'Protection paused for {minutes} min',
    '{name} zapnul(a) kameru':
        '{name} turned on the camera',
    '{name} zapnul(a) mikrofon':
        '{name} turned on the microphone',
    'Používá ho: {name}':
        'Used by: {name}',
    'Nastavení použito i pro rychlé jádro.':
        'Settings applied to the fast engine as well.',
    'zrušeno':
        'cancelled',
    'Rychlé jádro zatím používá předchozí nastavení.':
        'The fast engine is still using the previous settings.',
    'Úsporný režim zapnut':
        'Power-saving mode on',
    'Úsporný režim vypnut':
        'Power-saving mode off',
    'Čeká {n} neošetřených hrozeb':
        '{n} unresolved threats pending',
    'Služba clamd neběží':
        'The clamd service is not running',
    'Ochrana v reálném čase běží v omezeném režimu. Jedním klikem ji nastavíme.':
        "Real-time protection is running in limited mode. We'll set it up with one click.",
    'Nová síť bez určeného profilu':
        'New network without a profile',
    'Řekněte Strážci, jestli jde o domácí nebo veřejnou síť.':
        'Tell Strážce whether this is a home or a public network.',
    '<b>{name}</b> právě používá kameru.':
        '<b>{name}</b> is using the camera right now.',
    '<b>{name}</b> právě používá mikrofon.':
        '<b>{name}</b> is using the microphone right now.',
    'Virová databáze je {v0} dní stará':
        'The virus database is {v0} days old',
    'Obnoví se automaticky v {v0}.':
        'It will resume automatically at {v0}.',
    'Ano':
        'Yes',
    'Hotovo':
        'Done',
    'Operace se nezdařila':
        'The operation failed',
    'Zrušit':
        'Cancel',
    'Potvrďte prosím oprávnění správce v systémovém okně…':
        'Please confirm administrator access in the system dialog…',
    'Zavřít':
        'Close',
    'Vše proběhlo v pořádku.':
        'Everything went fine.',
    'Ověření bylo zrušeno.':
        'Authentication was cancelled.',
    'Podrobnosti najdete níže.':
        'See the details below.',
    'Přehled':
        'Overview',
    'Kontrola počítače':
        'Computer scan',
    'Ochrana':
        'Protection',
    'Firewall a síť':
        'Firewall & network',
    'Soukromí':
        'Privacy',
    'Zabezpečení':
        'Security',
    'Aktualizace':
        'Updates',
    'Karanténa':
        'Quarantine',
    'Nástroje':
        'Tools',
    'Protokoly':
        'Logs',
    'Nastavení':
        'Settings',
    'Otevřít Strážce':
        'Open Strážce',
    'Aktualizovat databázi':
        'Update database',
    'Pozastavit ochranu':
        'Pause protection',
    'Do restartu':
        'Until restart',
    'Obnovit ochranu':
        'Resume protection',
    'Ukončit':
        'Quit',
    'Aktualizace virové databáze':
        'Virus database update',
    'Databáze je aktuální':
        'The database is up to date',
    'Aktualizace se nezdařila':
        'The update failed',
    'Změna vzhledu':
        'Appearance change',
    'Vzhled se použije po restartu Strážce. Restartovat nyní?':
        'The appearance will be applied after Strážce restarts. Restart now?',
    'Restartovat':
        'Restart',
    'Internet Security pro Linux':
        'Internet Security for Linux',
    'Virová databáze aktualizována':
        'Virus database updated',
    'Aktualizace databáze selhala':
        'Database update failed',
    'Hrozba zablokována':
        'Threat blocked',
    'Nalezena hrozba':
        'Threat found',
    'K dispozici je {APP_NAME} {version} (máte {VERSION}).':
        '{APP_NAME} {version} is available (you have {VERSION}).',
    'Nová verze Strážce':
        'New version of Strážce',
    'Stáhnout a nainstalovat':
        'Download and install',
    'Otevřít stránku vydání':
        'Open the release page',
    'Strážce dál chrání počítač na pozadí.':
        'Strážce keeps protecting your computer in the background.',
    'Ukončit Strážce?':
        'Quit Strážce?',
    'Probíhá kontrola – bude zastavena.':
        'A scan is running – it will be stopped.',
    'Databáze: {v0}\nAktualizováno: {v1}':
        'Database: {v0}\nUpdated: {v1}',
    'Strážce: {title}':
        'Strážce: {title}',
    'Stahuji aktualizaci…':
        'Downloading update…',
    'Verze {VERSION} · jádro ClamAV':
        'Version {VERSION} · ClamAV engine',
    'Nastavení služby clamd':
        'clamd service setup',
    'Služba clamd běží':
        'The clamd service is running',
    'Nastavení clamd se nezdařilo':
        'clamd setup failed',
    'Nalezeno {n} hrozeb. Klikněte pro podrobnosti.':
        '{n} threats found. Click for details.',
    '{name}\n{desc}\nSoubor byl přesunut do karantény.':
        '{name}\n{desc}\nThe file was moved to quarantine.',
    'Připojeno médium: {v0}':
        'Media connected: {v0}',
    'Připojeno nové médium':
        'New media connected',
    '{APP_NAME} {VERSION} – první spuštění':
        '{APP_NAME} {VERSION} – first start',
    'Přesunout do karantény?':
        'Move to quarantine?',
    'Přesunout':
        'Move',
    'verze ':
        'version ',
    '%d. %m. %H:%M':
        '%m-%d %H:%M',
    'Bez hrozeb · {files_done} souborů.':
        'No threats · {files_done} files.',
    'Kontroluji nové médium {v0}…':
        'Scanning new media {v0}…',
    'Bezpečnostní aktualizace systému':
        'System security updates',
    'ručně':
        'manual',
    'Povolit soubory?':
        'Allow files?',
    'Povolit':
        'Allow',
    'Automatické aktualizace zapnuty.':
        'Automatic updates turned on.',
    'Zkontrolovat <b>{v0}</b> na viry?':
        'Scan <b>{v0}</b> for viruses?',
    'Aktualizace nainstalovány':
        'Updates installed',
    'Aktualizace se nezdařily':
        'The updates failed',
    'Nová síť {name}: {label}':
        'New network {name}: {label}',
    'Strážce tyto soubory přestane hlásit jako hrozbu:<br>':
        'Strážce will stop reporting these files as threats:<br>',
    'Označit jako škodlivé?':
        'Mark as malicious?',
    'Označit':
        'Mark',
    'Nepodařilo se: ':
        'Failed: ',
    'Aktualizace nainstalována':
        'Update installed',
    'Aktualizace selhala':
        'Update failed',
    'Restartujte Strážce.':
        'Restart Strážce.',
    'Automatické aktualizace zapnuty':
        'Automatic updates turned on',
    'Síť „{name}“: {label}.':
        'Network “{name}”: {label}.',
    'V karanténě: ':
        'In quarantine: ',
    'Povoleno souborů: {n}':
        'Files allowed: {n}',
    '<br><br>Strážce je bude hledat a izolovat všude.':
        '<br><br>Strážce will look for them and isolate them everywhere.',
    'Vypnout SSH server?':
        'Turn off the SSH server?',
    'Pokud se k tomuto počítači nepřipojujete na dálku přes SSH, nic se nezmění. Jde kdykoli znovu zapnout.':
        "If you don't connect to this computer remotely over SSH, nothing changes. You can turn it back on at any time.",
    'SSH server vypnut.':
        'SSH server turned off.',
    'Automatické zamykání zapnuto.':
        'Automatic lock turned on.',
    'Nepodařilo se – nastavte ho v Nastavení systému.':
        'Failed – set it in your System Settings.',
    'Vyberte, co chcete zkontrolovat. Kontrola využívá všechny schopnosti jádra ClamAV podle zvolené úrovně ochrany.':
        'Choose what you want to scan. The scan uses all capabilities of the ClamAV engine according to the selected protection level.',
    'Virová databáze ClamAV se aktualizuje automaticky několikrát denně. Nové hrozby tak poznáte do pár hodin od objevení.':
        'The ClamAV virus database updates automatically several times a day, so new threats are recognised within hours of discovery.',
    'Strážce hlídá soubory ve chvíli, kdy se objeví – ještě než je stihnete otevřít.':
        'Strážce checks files the moment they appear – before you even get to open them.',
    'Soubory v karanténě jsou zašifrované a nemohou nic provést. Můžete je obnovit, odeslat k analýze nebo trvale smazat.':
        'Quarantined files are encrypted and cannot do anything. You can restore them, send them for analysis or delete them permanently.',
    'Pokročilé funkce ClamAV v jednoduché podobě.':
        'Advanced ClamAV features made simple.',
    'Vysoká':
        'High',
    'Střední':
        'Medium',
    'Nízká':
        'Low',
    'zabezpečení':
        'security',
    'připravuji':
        'preparing',
    'Hledat potenciálně nechtěné aplikace (PUA)':
        'Detect potentially unwanted applications (PUA)',
    'Adware, toolbary, nástroje pro vzdálený přístup, crackery.':
        'Adware, toolbars, remote access tools, cracks.',
    'Heuristická detekce':
        'Heuristic detection',
    'Hlásí podezřelé vlastnosti souborů i bez konkrétní signatury.':
        'Reports suspicious file properties even without a specific signature.',
    'Upozornit na dokumenty s makry':
        'Warn about documents with macros',
    'Office dokumenty s VBA makry – častý způsob šíření.':
        'Office documents with VBA macros – a common way of spreading.',
    'Upozornit na šifrované archivy a dokumenty':
        'Warn about encrypted archives and documents',
    'Obsah nelze zkontrolovat – útočníci toho zneužívají.':
        'The contents cannot be checked – attackers abuse this.',
    'Upozornit na poškozené spustitelné soubory':
        'Warn about damaged executables',
    'Poškozené programy (PE/ELF) bývají upravené malwarem.':
        'Damaged programs (PE/ELF) are often modified by malware.',
    'Upozornit na soubory přesahující limity':
        'Warn about files exceeding limits',
    'Soubor se nepodařilo zkontrolovat celý.':
        'The file could not be scanned completely.',
    'Phishing: nesoulad SSL odkazů v e-mailech':
        'Phishing: SSL link mismatch in e-mails',
    'Phishing: maskované odkazy v e-mailech':
        'Phishing: cloaked links in e-mails',
    'Rozpoznávat obrázky podle podobnosti':
        'Recognise images by similarity',
    'Odhalí známé podvodné obrázky i po drobných úpravách.':
        'Detects known scam images even after small modifications.',
    'E-maily a poštovní schránky':
        'E-mails and mailboxes',
    'PDF dokumenty':
        'PDF documents',
    'Office dokumenty (Word, Excel, OneNote…)':
        'Office documents (Word, Excel, OneNote…)',
    'Programy pro Windows (PE)':
        'Windows programs (PE)',
    'Programy pro Linux (ELF)':
        'Linux programs (ELF)',
    'Obrázky':
        'Images',
    'Chytré detekce (bytecode signatury)':
        'Smart detections (bytecode signatures)',
    'Hledat všechny shody v souboru (pomalejší)':
        'Find all matches in a file (slower)',
    'Ochrana v reálném čase':
        'Real-time protection',
    'Virová databáze':
        'Virus database',
    'Poslední kontrola':
        'Last scan',
    'Klikněte pro podrobnosti':
        'Click for details',
    'Úplnou kontrolu spustit s právy správce (zkontroluje i soubory jiných uživatelů a systému)':
        'Run the full scan with administrator rights (also checks files of other users and the system)',
    'Vybrat složku nebo disk…':
        'Choose a folder or disk…',
    'Vybrat soubory…':
        'Choose files…',
    'Vyberte složku ke kontrole':
        'Choose a folder to scan',
    'Vyberte soubory ke kontrole':
        'Choose files to scan',
    'Kontrola':
        'Scan',
    'Pozastavit':
        'Pause',
    'Zastavit':
        'Stop',
    'Pokračovat na pozadí':
        'Continue in background',
    'Připravuji…':
        'Preparing…',
    'Do karantény':
        'Quarantine',
    'Smazat':
        'Delete',
    'Je to falešný poplach (povolit)':
        "It's a false alarm (allow)",
    'Ignorovat tento typ detekce':
        'Ignore this detection type',
    'Otevřít složku':
        'Open folder',
    'Odeslat analytikům Cisco Talos':
        'Send to Cisco Talos analysts',
    'Automatické aktualizace databáze':
        'Automatic database updates',
    'Služba freshclam kontroluje nové signatury 12× denně, i když je Strážce zavřený.':
        'The freshclam service checks for new signatures 12× a day, even when Strážce is closed.',
    'Jádro ClamAV: —':
        'ClamAV engine: —',
    'Zkontrolovat aktualizace programu':
        'Check for program updates',
    'Kontroluji…':
        'Checking…',
    'Nastavit automaticky':
        'Set up automatically',
    'Služba clamd (rychlé jádro)':
        'clamd service (fast engine)',
    'Úsporný režim paměti':
        'Memory-saving mode',
    'Vypne službu clamd a ušetří přes 1 GB RAM. Ochrana v reálném čase pak kontroluje soubory v dávkách (se zpožděním několika sekund) a každá kontrola začíná načtením databáze (20–40 s). Vhodné pro slabší počítače.':
        'Turns off the clamd service and saves over 1 GB of RAM. Real-time protection then checks files in batches (with a delay of a few seconds) and every scan starts by loading the database (20–40 s). Suitable for less powerful computers.',
    'Úplná kontrola':
        'Full scan',
    'Sledovat složku':
        'Watch folder',
    'Vypnuto – nově stažené soubory se nekontrolují.':
        'Off – newly downloaded files are not scanned.',
    'Karanténa je prázdná':
        'Quarantine is empty',
    'Obnovit do složky':
        'Restore to folder',
    'Test ochrany':
        'Protection test',
    'Výjimky':
        'Exceptions',
    'Vlastní detekce':
        'Custom detections',
    'Odeslat vzorek':
        'Submit sample',
    'Diagnostika':
        'Diagnostics',
    'Testuji…':
        'Testing…',
    'Povolit soubory':
        'Allow files',
    'Ignorovat detekci':
        'Ignore detection',
    'Název signatury (např. PUA.Win.Tool.Agent-1):':
        'Signature name (e.g. PUA.Win.Tool.Agent-1):',
    'Označit jako škodlivé':
        'Mark as malicious',
    'Importovat signatury':
        'Import signatures',
    'Signatury ClamAV/YARA (*.ndb *.hdb *.hsb *.ldb *.cdb *.mdb *.msb *.yar *.yara *.ign2 *.fp *.sfp *.cvd *.cld *.wdb *.pdb *.ftm *.cbc)':
        'ClamAV/YARA signatures (*.ndb *.hdb *.hsb *.ldb *.cdb *.mdb *.msb *.yar *.yara *.ign2 *.fp *.sfp *.cvd *.cld *.wdb *.pdb *.ftm *.cbc)',
    'Nerozpoznaný virus (soubor JE škodlivý)':
        'Undetected virus (the file IS malicious)',
    'Falešný poplach (soubor NENÍ škodlivý)':
        'False alarm (the file is NOT malicious)',
    'Cesta k souboru':
        'File path',
    'Vybrat…':
        'Choose…',
    'Název detekce nebo krátký popis':
        'Detection name or short description',
    'váš@email.cz (vyžaduje Talos)':
        'your@email.com (required by Talos)',
    'Odeslat':
        'Send',
    'Soubor k odeslání':
        'File to send',
    'Odesílám…':
        'Sending…',
    'Načítám…':
        'Loading…',
    'Hledat…':
        'Search…',
    'Exportovat protokol':
        'Export log',
    'Vymazat protokol?':
        'Clear the log?',
    'Statistiky kontrol zůstanou zachovány.':
        'Scan statistics will be kept.',
    'Vymazat':
        'Clear',
    'Používáte vlastní nastavení jádra.':
        'You are using custom engine settings.',
    'Zobrazit pokročilá nastavení jádra ClamAV':
        'Show advanced ClamAV engine settings',
    'Vyloučené přípony, např. iso, vmdk, qcow2':
        'Excluded extensions, e.g. iso, vmdk, qcow2',
    'Tmavý':
        'Dark',
    'Světlý':
        'Light',
    'Světlý – Mušle':
        'Light – Mussel',
    'Vyloučit složku':
        'Exclude folder',
    'Zachycené hrozby – posledních 14 dní':
        'Threats caught – last 14 days',
    'Statistiky':
        'Statistics',
    'Probíhá kontrola…':
        'Scan in progress…',
    'Doporučujeme zapnout':
        'We recommend turning it on',
    'Chybí':
        'Missing',
    'Stáhněte databázi':
        'Download the database',
    'Zatím neproběhla':
        'Not run yet',
    'Spusťte první kontrolu':
        'Run your first scan',
    'Bezpečně izolováno':
        'Safely isolated',
    'Prázdná':
        'Empty',
    '%d.%m':
        '%m/%d',
    'Provedené kontroly':
        'Scans performed',
    'Zkontrolované soubory':
        'Files scanned',
    'Nalezené hrozby celkem':
        'Total threats found',
    'Jádro ClamAV':
        'ClamAV engine',
    'Plánovaná kontrola':
        'Scheduled scan',
    'Stažené soubory, plocha, dokumenty, prohlížeče, e-mail, autostart a dočasné složky. Za pár minut.':
        'Downloads, desktop, documents, browsers, e-mail, autostart and temporary folders. Takes a few minutes.',
    'Celý počítač včetně systému. Trvá déle – můžete u ní dál pracovat.':
        'The whole computer including the system. Takes longer – you can keep working.',
    'Vyberte konkrétní složku nebo disk.':
        'Choose a specific folder or disk.',
    'Výměnná média':
        'Removable media',
    'Flash disky, SD karty a externí disky.':
        'USB flash drives, SD cards and external disks.',
    'Není připojené žádné výměnné médium.':
        'No removable media is connected.',
    'Nalezená hrozba':
        'Threat found',
    'Detekce':
        'Detection',
    'načítám databázi':
        'loading database',
    'Pokračovat':
        'Continue',
    'Pozastaveno':
        'Paused',
    'Nalezené hrozby':
        'Threats found',
    'Soubor':
        'File',
    'Co to je':
        'What it is',
    'Závažnost':
        'Severity',
    'Stav':
        'Status',
    'Je to falešný poplach':
        "It's a false alarm",
    'Ignorovat tento typ':
        'Ignore this type',
    'Kontrola byla zastavena':
        'The scan was stopped',
    'Aktualizovat nyní':
        'Update now',
    'Načtené databáze signatur':
        'Loaded signature databases',
    'Databáze':
        'Database',
    'Verze':
        'Version',
    'Signatur':
        'Signatures',
    'Sestaveno':
        'Built',
    'Poslední záznamy aktualizační služby':
        'Recent update service entries',
    'Hlídat nové verze Strážce':
        'Watch for new versions of Strážce',
    'Při spuštění zkontroluje GitHub a nabídne instalaci jedním klikem.':
        'Checks GitHub at startup and offers one-click installation.',
    'Služba freshclam není nainstalována – nainstalujte ClamAV.':
        'The freshclam service is not installed – install ClamAV.',
    'Virová databáze chybí':
        'The virus database is missing',
    'Bez databáze nelze rozpoznat žádné hrozby. Klikněte na Aktualizovat nyní.':
        'Without a database no threats can be recognised. Click Update now.',
    'Obnovit':
        'Refresh',
    'Sledované složky':
        'Watched folders',
    'Přidat složku':
        'Add folder',
    'Odebrat':
        'Remove',
    'Celá domovská složka':
        'Entire home folder',
    'Systémová ochrana při přístupu (clamonacc)':
        'System on-access protection (clamonacc)',
    'Blokuje otevření infikovaného souboru ještě před jeho spuštěním – pro všechny programy a uživatele. Využívá jádro Linuxu (fanotify). Doporučeno pro pokročilé, vyžaduje službu clamd.':
        'Blocks opening an infected file before it runs – for all programs and users. Uses the Linux kernel (fanotify). Recommended for advanced users, requires the clamd service.',
    'Zeptat se':
        'Ask',
    'Zkontrolovat automaticky':
        'Scan automatically',
    'Nic nedělat':
        'Do nothing',
    'Po připojení flashky nebo disku':
        'When a USB drive or disk is connected',
    'Výměnná média jsou častým zdrojem nákazy.':
        'Removable media are a common source of infection.',
    'Běží na pozadí přes systemd, i když je okno zavřené. Zmeškaný termín se dožene.':
        'Runs in the background via systemd, even when the window is closed. A missed run is caught up.',
    'Denně':
        'Daily',
    'Týdně':
        'Weekly',
    'pondělí':
        'Monday',
    'úterý':
        'Tuesday',
    'středa':
        'Wednesday',
    'čtvrtek':
        'Thursday',
    'pátek':
        'Friday',
    'sobota':
        'Saturday',
    'neděle':
        'Sunday',
    'Jak často':
        'How often',
    'Den':
        'Day',
    'Čas':
        'Time',
    'Typ':
        'Type',
    'Uložit plán':
        'Save schedule',
    'Plán kontrol uložen.':
        'Scan schedule saved.',
    'Plán se nepodařilo nastavit (systemd --user).':
        'The schedule could not be set (systemd --user).',
    'Sleduje se celá domovská složka (kromě mezipaměti).':
        'The entire home folder is watched (except caches).',
    'Zapínám systémovou ochranu':
        'Turning on system protection',
    'Vypínám systémovou ochranu':
        'Turning off system protection',
    'Vypnuto úsporným režimem – kontroly používají clamscan.':
        'Off due to memory-saving mode – scans use clamscan.',
    'Plánovaná kontrola není aktivní.':
        'The scheduled scan is not active.',
    'Smazat vše':
        'Delete all',
    'Původní umístění':
        'Original location',
    'Datum':
        'Date',
    'Velikost':
        'Size',
    'Obnovit a povolit':
        'Restore and allow',
    'Obnovit jinam…':
        'Restore elsewhere…',
    'Odeslat k analýze':
        'Send for analysis',
    'Obnovit soubory?':
        'Restore files?',
    'Trvale smazat?':
        'Delete permanently?',
    'Vyprázdnit karanténu?':
        'Empty the quarantine?',
    'Všechny soubory budou trvale smazány.':
        'All files will be permanently deleted.',
    'Ověřte, že ochrana opravdu funguje':
        'Verify that protection really works',
    'Test používá mezinárodní testovací soubor EICAR. Je zcela neškodný – jen ho všechny antiviry záměrně rozpoznávají jako hrozbu.':
        'The test uses the international EICAR test file. It is completely harmless – all antiviruses simply recognise it as a threat on purpose.',
    'Otestovat kontrolu souborů':
        'Test file scanning',
    'Otestovat ochranu v reálném čase':
        'Test real-time protection',
    'Ochrana v reálném čase je vypnutá.':
        'Real-time protection is off.',
    'Testovací soubor EICAR máte v povolených souborech (Výjimky) – ochrana ho proto záměrně propustí. Odeberte ho z výjimek a test zopakujte.':
        'The EICAR test file is in your allowed files (Exceptions), so protection deliberately lets it through. Remove it from exceptions and repeat the test.',
    'chybí knihovna python3-watchdog':
        'the python3-watchdog library is missing',
    'Test ochrany v reálném čase selhal':
        'The real-time protection test failed',
    'Povolené soubory':
        'Allowed files',
    'Soubory, které ClamAV hlásil omylem (falešný poplach). Povolení platí jen pro přesně tento obsah souboru – pokud se změní, bude znovu kontrolován.':
        'Files that ClamAV reported by mistake (false alarm). The exception applies only to exactly this file content – if it changes, it will be scanned again.',
    'Název':
        'Name',
    'Povolit soubor…':
        'Allow a file…',
    'Ignorované typy detekcí':
        'Ignored detection types',
    'Názvy signatur ClamAV, které se nebudou hlásit nikde.':
        'ClamAV signature names that will not be reported anywhere.',
    'Přidat…':
        'Add…',
    'Soubory označené jako škodlivé':
        'Files marked as malicious',
    'Víte o souboru, který je nebezpečný, ale ClamAV ho nepozná? Označte ho a Strážce ho bude hledat všude (podle otisku SHA-256).':
        "Know of a dangerous file that ClamAV doesn't recognise? Mark it and Strážce will look for it everywhere (by its SHA-256 fingerprint).",
    'Označit soubor…':
        'Mark a file…',
    'Další databáze signatur a pravidla YARA':
        'Additional signature databases and YARA rules',
    'Importujte databáze třetích stran (.ndb, .hdb, .ldb, .cdb, …) nebo pravidla YARA (.yar). ClamAV je před importem ověří.':
        'Import third-party databases (.ndb, .hdb, .ldb, .cdb, …) or YARA rules (.yar). ClamAV verifies them before import.',
    'Importovat…':
        'Import…',
    'Použít i pro systémovou ochranu':
        'Use for system protection too',
    'Výjimky a vlastní detekce platí okamžitě. Rychlému jádru clamd a ochraně při přístupu se předají automaticky (případně potvrďte heslo).':
        'Exceptions and custom detections take effect immediately. They are passed to the fast clamd engine and on-access protection automatically (you may need to confirm your password).',
    'Pomozte zlepšit ClamAV':
        'Help improve ClamAV',
    'Odešlete soubor analytikům Cisco Talos, kteří ClamAV vyvíjejí. Nahlaste virus, který nebyl rozpoznán, nebo neškodný soubor, který byl označen omylem.':
        'Send a file to the Cisco Talos analysts who develop ClamAV. Report a virus that was not detected, or a harmless file that was flagged by mistake.',
    'Typ hlášení':
        'Report type',
    'Název / popis':
        'Name / description',
    'Nástroj clamsubmit není nainstalován (součást balíčku ClamAV).':
        'The clamsubmit tool is not installed (part of the ClamAV package).',
    'Zadejte platný e-mail.':
        'Enter a valid e-mail.',
    'Vyberte existující soubor.':
        'Choose an existing file.',
    'Kopírovat':
        'Copy',
    '== Parametry kontroly ==':
        '== Scan parameters ==',
    'Všechny události':
        'All events',
    'Kontroly':
        'Scans',
    'Hrozby':
        'Threats',
    'Systém':
        'System',
    'Exportovat…':
        'Export…',
    'Událost':
        'Event',
    'Protokol uložen.':
        'Log saved.',
    'Úroveň ochrany':
        'Protection level',
    'Kontrolované typy souborů':
        'Scanned file types',
    'Limity':
        'Limits',
    'Když najdu hrozbu':
        'When a threat is found',
    'Automaticky přesunout do karantény (doporučeno)':
        'Move to quarantine automatically (recommended)',
    'Nejbezpečnější. Soubor jde kdykoli obnovit.':
        'The safest option. The file can be restored at any time.',
    'Zeptat se mě':
        'Ask me',
    'Ochrana v reálném čase přesto hrozbu okamžitě izoluje.':
        'Real-time protection still isolates the threat immediately.',
    'Pouze zaznamenat':
        'Log only',
    'Nic se nepřesouvá – jen pro pokročilé.':
        'Nothing is moved – for advanced users only.',
    'Vyloučené složky':
        'Excluded folders',
    'Tyto složky se nikdy nekontrolují (kontrola ani ochrana v reálném čase).':
        'These folders are never scanned (neither by scans nor by real-time protection).',
    'Obecné':
        'General',
    'Vzhled':
        'Appearance',
    'Spouštět po přihlášení':
        'Start after login',
    'Ochrana v reálném čase běží od startu systému.':
        'Real-time protection runs from system startup.',
    'Zavřením okna jen skrýt do lišty':
        'Closing the window only hides it to the tray',
    'Strážce dál chrání na pozadí.':
        'Strážce keeps protecting in the background.',
    'Oznámení na ploše':
        'Desktop notifications',
    'Upozornění na nálezy a dokončené kontroly.':
        'Notifications about detections and finished scans.',
    ' pokročilá nastavení jádra ClamAV':
        ' advanced ClamAV engine settings',
    'Doporučené kroky':
        'Recommended steps',
    'Obnoví se automaticky':
        'Resumes automatically',
    'nenainstalováno':
        'not installed',
    'Zkontrolováno':
        'Scanned',
    'Rychlost':
        'Speed',
    'Uplynulo':
        'Elapsed',
    'Zbývá':
        'Remaining',
    'Načítám virovou databázi (několik sekund)…':
        'Loading the virus database (a few seconds)…',
    'Kontrolu se nepodařilo spustit':
        'The scan could not be started',
    'Trvale smazat soubory?':
        'Delete files permanently?',
    'Nepodařilo se změnit nastavení: ':
        'Could not change the setting: ',
    'Automatické aktualizace ':
        'Automatic updates ',
    'Databáze je zastaralá':
        'The database is outdated',
    'Složka databáze: {dir}':
        'Database folder: {dir}',
    'běží':
        'running',
    'neběží':
        'not running',
    'Složka neexistuje':
        'The folder does not exist',
    'Zapnout úsporný režim?':
        'Turn on memory-saving mode?',
    'Služba clamd se vypne a uvolní přes 1 GB paměti.<br>Ochrana zůstane zapnutá, jen bude pomalejší. Systémová ochrana při přístupu se vypne.':
        'The clamd service will be stopped, freeing over 1 GB of memory.<br>Protection stays on, it will just be slower. System on-access protection will be turned off.',
    'Přepínám… (':
        'Switching… (',
    'Nejprve nastavte službu clamd.':
        'Set up the clamd service first.',
    'Systémová ochrana zapnuta':
        'System protection turned on',
    'Systémová ochrana vypnuta':
        'System protection turned off',
    ' · paměť {v0}':
        ' · memory {v0}',
    'Znovu nastavit':
        'Set up again',
    'Neběží. Bez ní je ochrana v reálném čase pomalejší. Strážce ji nastaví za vás (instalace, konfigurace, SELinux, spuštění).':
        'Not running. Without it, real-time protection is slower. Strážce will set it up for you (installation, configuration, SELinux, start).',
    'Detekce: {signature}<br>{v0}<br><br>Původně: {path}<br>SHA-256: <small>{sha256}</small><br>Zdroj: {source}':
        'Detection: {signature}<br>{v0}<br><br>Originally: {path}<br>SHA-256: <small>{sha256}</small><br>Source: {source}',
    'Obnovujte jen soubory, kterým opravdu věříte.':
        'Only restore files you really trust.',
    '❌ Testovací soubor nebyl rozpoznán. Zkontrolujte virovou databázi.':
        '❌ The test file was not detected. Check the virus database.',
    'neznámý důvod':
        'unknown reason',
    'Vytvořen testovací soubor v {target} – čekám na zásah ochrany (max. {limit} s)…':
        'Test file created in {target} – waiting for protection to react (max. {limit} s)…',
    'Událost o novém souboru dorazila':
        'The new-file event arrived',
    'Událost o novém souboru NEDORAZILA (problém se sledováním složky)':
        'The new-file event DID NOT ARRIVE (folder watching problem)',
    '✅ Odesláno, děkujeme.':
        '✅ Sent, thank you.',
    'Vzorek odeslán Cisco Talos':
        'Sample sent to Cisco Talos',
    'Odeslání vzorku selhalo':
        'Sending the sample failed',
    'Max. velikost souboru':
        'Max. file size',
    'Max. vnoření archivů':
        'Max. archive nesting',
    'Max. souborů v archivu':
        'Max. files in an archive',
    'Úroveň ochrany: {label}':
        'Protection level: {label}',
    'Skrýt':
        'Hide',
    'Opravit vše':
        'Fix all',
    ' + systémová':
        ' + system',
    'Aktivní':
        'Active',
    'bez hrozeb':
        'no threats',
    '{v0:.0f} souborů/s · {v1}/s':
        '{v0:.0f} files/s · {v1}/s',
    'Stihli jsme zkontrolovat {files} souborů za {dur}.':
        'We managed to scan {files} files in {dur}.',
    'Nebylo co kontrolovat':
        'There was nothing to scan',
    'Čeká':
        'Pending',
    'Odstraněno':
        'Removed',
    '{n} souborů nešlo otevřít kvůli oprávněním – pro jejich kontrolu spusťte úplnou kontrolu s právy správce.':
        '{n} files could not be opened due to permissions – to scan them, run the full scan with administrator rights.',
    'V karanténě':
        'Quarantined',
    '%d. %m. %Y %H:%M':
        '%Y-%m-%d %H:%M',
    'Jádro ClamAV: {v0} · služba clamd: ':
        'ClamAV engine: {v0} · clamd service: ',
    'Pozastaveno do {t}':
        'Paused until {t}',
    'vypínám clamd':
        'stopping clamd',
    'spouštím clamd a načítám databázi':
        'starting clamd and loading the database',
    'Nepodařilo se přepnout: ':
        'Could not switch: ',
    'Úsporný režim zapnut.':
        'Memory-saving mode on.',
    'Úsporný režim vypnut – clamd běží.':
        'Memory-saving mode off – clamd is running.',
    'Příští kontrola: {next_scheduled}':
        'Next scan: {next_scheduled}',
    ' Soubory budou zároveň přidány mezi povolené, takže už nebudou hlášeny.':
        " The files will also be added to the allowed list, so they won't be reported again.",
    'Smazat {n} položek z karantény? Nelze vrátit.':
        'Delete {n} items from quarantine? This cannot be undone.',
    '❌ Ochrana v reálném čase neběží: {why}.':
        '❌ Real-time protection is not running: {why}.',
    '✅ Ochrana v reálném čase zasáhla během pár sekund ({sig}).':
        '✅ Real-time protection reacted within a few seconds ({sig}).',
    'Sledované složky: {v0}':
        'Watched folders: {v0}',
    'Zkontrolováno souborů: {scanned}, zablokováno: {detected}':
        'Files scanned: {scanned}, blocked: {detected}',
    'Importováno: ':
        'Imported: ',
    'Odeslání selhalo: ':
        'Sending failed: ',
    'clamd adresa: {address}':
        'clamd address: {address}',
    'clamd běží: {alive}':
        'clamd running: {alive}',
    'clamd verze: {version}':
        'clamd version: {version}',
    '%d. %m. %Y %H:%M:%S':
        '%Y-%m-%d %H:%M:%S',
    'Aktivní · úsporně':
        'Active · economical',
    'Kontrola v dávkách, šetří paměť':
        'Batch scanning, saves memory',
    '{n:,} souborů':
        '{n:,} files',
    'Kontroluji soubory přes rychlé jádro clamd…':
        'Scanning files with the fast clamd engine…',
    'Kontroluji soubory…':
        'Scanning files…',
    'Ve vybraném místě nejsou žádné soubory, nebo k nim nemáte přístup.':
        "There are no files in the selected location, or you don't have access to them.",
    'Žádné hrozby nenalezeny':
        'No threats found',
    'Smazat {n} souborů? Tuto akci nelze vrátit.':
        'Delete {n} files? This action cannot be undone.',
    'smazáno':
        'deleted',
    'Smazáno':
        'Deleted',
    'Nelze smazat':
        'Cannot delete',
    'Poslední aktualizace {v0}.':
        'Last updated {v0}.',
    'Máte nejnovější verzi {VERSION}.':
        'You have the latest version {VERSION}.',
    'Aktivní · zkontrolováno {scanned} souborů, zablokováno {detected}':
        'Active · {scanned} files scanned, {detected} blocked',
    'Omezený režim – bez služby clamd se soubory kontrolují v dávkách a pomaleji.':
        'Limited mode – without the clamd service, files are scanned in batches and more slowly.',
    ' Nastavení ochrany ještě nebylo předáno.':
        ' Protection settings have not been applied yet.',
    '✅ Funguje! Testovací soubor rozpoznán jako {v0}.':
        '✅ It works! The test file was detected as {v0}.',
    'Sledování: {v0} · režim: {mode}':
        'Watching: {v0} · mode: {mode}',
    'Poslední chyba: {last_error}':
        'Last error: {last_error}',
    'Test clamd: {error}':
        'clamd test: {error}',
    '❌ Ochrana nezasáhla do {v0} s.\n':
        '❌ Protection did not react within {v0} s.\n',
    '{v0}: příliš malý soubor (ClamAV kontroluje až od 6 bajtů).':
        '{v0}: file too small (ClamAV only scans files of 6 bytes or more).',
    '(z karantény) {name}':
        '(from quarantine) {name}',
    'Okamžitá kontrola{extra}':
        'Instant scanning{extra}',
    'Omezený režim':
        'Limited mode',
    'Spusťte službu clamd':
        'Start the clamd service',
    'Spouští se…':
        'Starting…',
    'Vyhledávám soubory… {n:,}':
        'Looking for files… {n:,}',
    ' (Nastavení → Vyloučené složky).':
        ' (Settings → Excluded folders).',
    'Povoleno':
        'Allowed',
    'Detekce ignorována':
        'Detection ignored',
    'Aktivní v úsporném režimu · soubory se kontrolují v dávkách · zkontrolováno {scanned}, zablokováno {detected}':
        'Active in memory-saving mode · files are scanned in batches · {scanned} scanned, {detected} blocked',
    'Běží ({v0}){mem} – databáze je jednou v paměti, kontroly i ochrana ji sdílejí a začínají okamžitě.':
        'Running ({v0}){mem} – the database is loaded once in memory; scans and protection share it and start instantly.',
    'Vybrané místo je ve vyloučených složkách: ':
        'The selected location is in the excluded folders: ',
    'Nalezeno hrozeb: {n}':
        'Threats found: {n}',
    'Hrozby jsou automaticky přesouvány do karantény.':
        'Threats are automatically moved to quarantine.',
    'Vyberte, co s nimi udělat.':
        'Choose what to do with them.',
    'Zkontrolováno {files} souborů ({v0}) za {dur}.':
        'Scanned {files} files ({v0}) in {dur}.',
    'Smazáno: {v0}':
        'Deleted: {v0}',
    'Poslední aktualizace {v0} · celkem {total:,} signatur':
        'Last updated {v0} · {total:,} signatures in total',
    'Zkontrolováno {files} souborů za {dur}. ':
        'Scanned {files} files in {dur}. ',
    'Chrání počítač před nevyžádanými spojeními ze sítě a internetu. Stačí říct, v jaké síti právě jste.':
        "Protects your computer from unwanted connections from the network and the internet. Just tell it what kind of network you're on.",
    'Uvidíte, která aplikace zapnula kameru nebo mikrofon, a jedním klikem je můžete vypnout.':
        'See which application turned on the camera or microphone, and turn them off with one click.',
    'Celkový přehled zabezpečení počítače. U každé slabiny najdete tlačítko, které ji opraví.':
        "An overview of your computer's security. Every weakness has a button that fixes it.",
    'Informace':
        'Information',
    'Strážce zapne firewall a nastaví ho tak, aby:<br>• neznámé sítě byly chráněné jako <b>veřejné</b>,<br>• sdílení a propojení fungovalo jen v <b>domácí síti</b>.':
        'Strážce will turn on the firewall and set it up so that:<br>• unknown networks are protected as <b>public</b>,<br>• sharing and pairing only work on your <b>home network</b>.',
    'Aplikace a služby':
        'Applications and services',
    'Zjišťuji stav firewallu…':
        'Checking firewall status…',
    'Zapnout a nastavit firewall':
        'Turn on and set up the firewall',
    'Aktuální síť':
        'Current network',
    'Nastavení firewallu':
        'Firewall setup',
    'Obnovit doporučené nastavení?':
        'Restore recommended settings?',
    'Povolené služby ve všech profilech se vrátí na doporučené hodnoty. Služby, které jste povolili ručně, bude potřeba povolit znovu.':
        'Allowed services in all profiles will be reset to recommended values. Services you allowed manually will need to be allowed again.',
    'Vrátit původní nastavení?':
        'Restore the original settings?',
    'Firewall se vrátí do stavu před úpravami Strážcem.':
        'The firewall will be returned to its state before Strážce changed it.',
    'Vrátit':
        'Restore',
    'vlastní port, např. 8080/tcp':
        'custom port, e.g. 8080/tcp',
    'Nastavení DNS':
        'DNS settings',
    'Zjišťuji…':
        'Checking…',
    'Opravit vše, co jde':
        'Fix everything possible',
    'Hledá programy, které se tajně spouštějí, odposlouchávají klávesnici, kradou hesla nebo se skrývají v systému.':
        'Looks for programs that start secretly, eavesdrop on the keyboard, steal passwords or hide in the system.',
    'Rychlá kontrola':
        'Quick check',
    'Hloubková kontrola celého systému':
        'Deep check of the whole system',
    'Chybí údaje':
        'Data missing',
    'Nová síť':
        'New network',
    'Rozhodnu se později':
        "I'll decide later",
    'Režim úkrytu':
        'Shelter mode',
    'Okamžitě zablokuje všechna spojení ze sítě do počítače – třeba na letišti nebo při podezření na útok. Internet dál funguje. Vypne se i restartem.':
        'Instantly blocks all incoming network connections to your computer – e.g. at an airport or if you suspect an attack. The internet keeps working. A restart also turns it off.',
    'Obnovit doporučené nastavení':
        'Restore recommended settings',
    'Vrátit původní nastavení systému':
        'Restore the original system settings',
    'Počítač není připojený k žádné síti.':
        'The computer is not connected to any network.',
    'Kabel':
        'Cable',
    '⚠ Tato Wi-Fi není zabezpečená heslem – ostatní mohou vidět váš provoz. Doporučujeme profil Veřejná síť a zapnuté bezpečné DNS.':
        '⚠ This Wi-Fi is not password-protected – others can see your traffic. We recommend the Public network profile and secure DNS.',
    '<br>Tyto služby povolím v domácí síti.':
        '<br>I will allow these services on your home network.',
    'Nastavit firewall':
        'Set up the firewall',
    'Firewall je zapnutý':
        'The firewall is on',
    'Firewall se nepodařilo nastavit':
        'The firewall could not be set up',
    'Firewall zapnut a nastaven':
        'Firewall turned on and set up',
    'Firewall zapnut':
        'Firewall turned on',
    'Firewall vypnut':
        'Firewall turned off',
    'Upravit profil:':
        'Edit profile:',
    'Co smí přicházet ze sítě':
        'What may come in from the network',
    'Zapněte jen to, co opravdu používáte. Odchozí spojení (prohlížení webu, e-mail, hry) fungují vždy.':
        'Only turn on what you really use. Outgoing connections (web browsing, e-mail, games) always work.',
    'Programy, které čekají na spojení ze sítě':
        'Programs waiting for network connections',
    'Seznam programů v tomto počítači, ke kterým se může někdo připojit. Zelené jsou dosažitelné, ostatní firewall blokuje.':
        'Programs on this computer that someone can connect to. Green ones are reachable, the firewall blocks the rest.',
    'V tomto profilu':
        'In this profile',
    'Povolit vybraný':
        'Allow selected',
    'Zablokovat vybraný':
        'Block selected',
    'Povolit port':
        'Allow port',
    '(neznámý – spuštěný jiným uživatelem)':
        '(unknown – started by another user)',
    'Vyberte program v tabulce.':
        'Select a program in the table.',
    'Zadejte port ve tvaru 8080/tcp nebo 6000-6010/udp.':
        'Enter the port as 8080/tcp or 6000-6010/udp.',
    'Otestovat':
        'Test',
    'Co je DNS?':
        'What is DNS?',
    'DNS je „telefonní seznam internetu“ – překládá názvy stránek na adresy. Bezpečný DNS server dokáže ve všech aplikacích najednou zablokovat podvodné a škodlivé stránky, reklamy i sledování. Strážce komunikaci s ním navíc šifruje, pokud to síť dovolí.':
        'DNS is the “phone book of the internet” – it translates site names to addresses. A secure DNS server can block scam and malicious sites, ads and tracking in all applications at once. Strážce also encrypts the communication with it when the network allows.',
    'Vyberte DNS server':
        'Choose a DNS server',
    'Použít vybraný DNS':
        'Use the selected DNS',
    'DNS se nepodařilo nastavit':
        'DNS could not be set',
    'Upozornit, když aplikace zapne kameru nebo mikrofon':
        'Notify me when an application turns on the camera or microphone',
    'Strážce hlídá přístup ke kameře a mikrofonu a ohlásí každou aplikaci, která je začne používat. Spotřeba je zanedbatelná.':
        'Strážce watches access to the camera and microphone and reports every application that starts using them. The overhead is negligible.',
    'Důvěryhodné aplikace (bez upozornění)':
        'Trusted applications (no notifications)',
    'Historie přístupů':
        'Access history',
    'Zařízení':
        'Device',
    'Aplikace':
        'Application',
    'Označit jako důvěryhodnou':
        'Mark as trusted',
    'Kamera nebyla nalezena.':
        'No camera was found.',
    'Zapnout kameru':
        'Turn on camera',
    'Vypnout kameru':
        'Turn off camera',
    'Zapnout mikrofon':
        'Unmute microphone',
    'Ztlumit mikrofon':
        'Mute microphone',
    'Webkamera zapnuta':
        'Webcam turned on',
    'Webkamera vypnuta':
        'Webcam turned off',
    'Mikrofon se nepodařilo přepnout.':
        'The microphone could not be switched.',
    'Zkontrolovat znovu':
        'Check again',
    'Nález':
        'Finding',
    'Podrobnosti':
        'Details',
    'Co se v počítači spouští a co je nainstalováno':
        'What starts on your computer and what is installed',
    'Položka':
        'Item',
    'Všechno důležité je v pořádku.':
        'Everything important is fine.',
    'Kontrola spywaru: ':
        'Spyware check: ',
    'Strážce: podezřelé nálezy':
        'Strážce: suspicious findings',
    'Hotovo.':
        'Done.',
    'Soubor patří správci – upravte ho ručně.':
        'The file belongs to the administrator – edit it manually.',
    'Jde o síť, které důvěřujete? Podle toho Strážce nastaví firewall.':
        'Is this a network you trust? Strážce will set up the firewall accordingly.',
    '⚠ Tato Wi-Fi není zabezpečená heslem. Doporučujeme Veřejnou síť.':
        '⚠ This Wi-Fi is not password-protected. We recommend Public network.',
    '<br><br>Zjistil jsem, že používáte:<br>• ':
        '<br><br>I found that you use:<br>• ',
    'Vypnout firewall?':
        'Turn off the firewall?',
    'Počítač nebude chráněný před nevyžádanými spojeními ze sítě. Doporučujeme ho nechat zapnutý.':
        'Your computer will not be protected from unwanted network connections. We recommend keeping it on.',
    'Režim úkrytu zapnut – počítač je v síti neviditelný.':
        'Shelter mode on – your computer is invisible on the network.',
    'Režim úkrytu vypnut.':
        'Shelter mode off.',
    'Režim úkrytu zapnut':
        'Shelter mode on',
    'Režim úkrytu vypnut':
        'Shelter mode off',
    'Doporučené nastavení obnoveno.':
        'Recommended settings restored.',
    'Původní nastavení obnoveno.':
        'Original settings restored.',
    'Firewall je vypnutý – nejdřív ho zapněte na záložce Firewall.':
        'The firewall is off – turn it on first on the Firewall tab.',
    'používáte':
        'in use',
    'Povolit SSH ve veřejné síti?':
        'Allow SSH on a public network?',
    'Kdokoli ve stejné síti se pak může pokusit přihlásit do vašeho počítače. Nedoporučujeme.':
        'Anyone on the same network could then try to log in to your computer. Not recommended.',
    'Přesto povolit':
        'Allow anyway',
    'Ručně povolené porty: ':
        'Manually allowed ports: ',
    'Povoleno.':
        'Allowed.',
    'Zablokováno.':
        'Blocked.',
    'Používáte: {name}':
        'You are using: {name}',
    '🔒 Šifrované spojení (DNS-over-TLS)':
        '🔒 Encrypted connection (DNS-over-TLS)',
    'Spojení s DNS serverem není šifrované':
        'The connection to the DNS server is not encrypted',
    '✅ Internet funguje':
        '✅ The internet works',
    '❌ Překlad jmen nefunguje':
        '❌ Name resolution does not work',
    'Počítač je chráněný před nevyžádanými spojeními.':
        'Your computer is protected from unwanted connections.',
    'Firewall není nainstalovaný':
        'The firewall is not installed',
    'Kdokoli ve stejné síti se může pokusit připojit k programům ve vašem počítači.':
        'Anyone on the same network can try to connect to programs on your computer.',
    'Webkamera':
        'Webcam',
    'Mikrofon':
        'Microphone',
    'Vypnutá – žádná aplikace ji nemůže použít.':
        'Off – no application can use it.',
    'Ztlumený – aplikace nic neuslyší.':
        'Muted – applications hear nothing.',
    'Právě se používá':
        'In use right now',
    'Nepoužívá se':
        'Not in use',
    'Vypnout webkameru?':
        'Turn off the webcam?',
    'Kamera se vypne pro všechny aplikace, dokud ji tady znovu nezapnete (i po restartu).':
        'The camera will be turned off for all applications until you turn it back on here (even after a restart).',
    'Mikrofon zapnut.':
        'Microphone unmuted.',
    'Mikrofon ztlumen.':
        'Microphone muted.',
    'Ukončit proces':
        'End process',
    'Vypnout službu':
        'Disable service',
    'Odebrat úlohu':
        'Remove task',
    'Odebrat řádek':
        'Remove line',
    'Otevřít':
        'Open',
    'Důvěřuji – nehlásit':
        "I trust it – don't report",
    'Výborné zabezpečení':
        'Excellent security',
    'Dobré, ale jde to lépe':
        'Good, but could be better',
    'Slabé zabezpečení':
        'Weak security',
    'bez nálezů':
        'no findings',
    ' vysoké závažnosti.':
        ' of high severity.',
    'Nic podezřelého nebylo nalezeno':
        'Nothing suspicious was found',
    'Záloha: {backup}':
        'Backup: {backup}',
    '<b>{name}</b> ({kind}) – zatím jste neurčili, o jakou síť jde. Dokud to neuděláte, chrání ji Strážce jako veřejnou. Vyberte jednu z možností:':
        "<b>{name}</b> ({kind}) – you haven't said what kind of network this is yet. Until you do, Strážce protects it as public. Choose one of the options:",
    '<b>{name}</b> ({kind}) – profil {v0}. Kliknutím profil změníte.':
        '<b>{name}</b> ({kind}) – profile {v0}. Click to change the profile.',
    'dosažitelný ze sítě':
        'reachable from the network',
    'blokováno firewallem':
        'blocked by the firewall',
    'DNS nastaveno: {name}':
        'DNS set: {name}',
    'reklamy se blokují':
        'ads are blocked',
    'reklamy se neblokují':
        'ads are not blocked',
    ' Používáte ufw – Strážce ho nahradí firewalld.':
        ' You are using ufw – Strážce will replace it with firewalld.',
    'Kamera':
        'Camera',
    '{v0} můžete zlepšit.':
        'You can improve {v0}.',
    'rkhunter není':
        'rkhunter is not',
    'Připojili jste se k síti „{name}“':
        'You connected to the network “{name}”',
    'Poslední kontrola: {v0} · ':
        'Last check: {v0} · ',
    'Hloubková kontrola: ':
        'Deep check: ',
    'Ukončit proces?':
        'End the process?',
    '{name}: povoleno':
        '{name}: allowed',
    '{name}: zakázáno':
        '{name}: blocked',
    ' Za posledních 24 hodin zablokováno {v0} o připojení.':
        ' {v0} to connect were blocked in the last 24 hours.',
    'Hloubkovou kontrolu se nepodařilo vyhodnotit.':
        'The deep check could not be evaluated.',
    'Soubor už neexistuje.':
        'The file no longer exists.',
    'Antivirové jádro ClamAV':
        'ClamAV antivirus engine',
    'Stažení a instalace jádra':
        'Engine download and installation',
    'Miliony signatur známých hrozeb':
        'Millions of signatures of known threats',
    'Rychlá kontrola (clamd)':
        'Fast scanning (clamd)',
    'Databáze trvale v paměti – okamžitá kontrola':
        'Database kept in memory – instant scanning',
    'Automatické aktualizace':
        'Automatic updates',
    'Nové signatury několikrát denně':
        'New signatures several times a day',
    'Hlídání stažených souborů a plochy':
        'Watching downloaded files and the desktop',
    'Ověření funkčnosti':
        'Functionality check',
    'Test neškodným souborem EICAR':
        'Test with the harmless EICAR file',
    'Strážce – nastavení ochrany':
        'Strážce – protection setup',
    'Vše potřebné stáhnu a nastavím sám. Stačí jednou potvrdit heslo správce.':
        "I'll download and set up everything myself. You just need to confirm the administrator password once.",
    'Zkusit znovu':
        'Try again',
    'Potvrďte prosím heslo správce v systémovém okně…':
        'Please confirm the administrator password in the system dialog…',
    'Předávám nastavení ochrany rychlému jádru…':
        'Passing protection settings to the fast engine…',
    'Ověřuji, že ochrana opravdu funguje…':
        'Verifying that protection really works…',
    'Hotovo – jste chráněni':
        'Done – you are protected',
    'Ochrana je aktivní a databáze se bude aktualizovat sama.':
        'Protection is active and the database will update itself.',
    'Úvodní nastavení dokončeno':
        'Initial setup completed',
    'čeká':
        'waiting',
    'probíhá…':
        'in progress…',
    'hotovo':
        'done',
    'chyba':
        'error',
    'omezeně':
        'limited',
    'Opravuji ochranu počítače':
        'Repairing computer protection',
    'Vítejte ve Strážci':
        'Welcome to Strážce',
    'Nastavení se nedokončilo':
        'Setup was not completed',
    'Nic se nepoškodilo – můžete to zkusit znovu.':
        'Nothing was damaged – you can try again.',
    'Přeskočit':
        'Skip',
    'Úvodní nastavení selhalo':
        'Initial setup failed',
    'Ochrana je nastavená, jen test nebyl potvrzen. Zkuste později Nástroje → Test ochrany.':
        'Protection is set up, only the test was not confirmed. Try Tools → Protection test later.',
    'Něco se nepovedlo – podrobnosti níže. Zkontrolujte připojení k internetu a zkuste to znovu.':
        'Something went wrong – see details below. Check your internet connection and try again.',
    'Test zachycen jako {sig}. Strážce teď běží na pozadí a o nic se nemusíte starat.':
        "The test was caught as {sig}. Strážce now runs in the background and you don't need to worry about anything.",
    'Přetáhněte sem soubory nebo složky ke kontrole':
        'Drag files or folders here to scan them',
    'Okamžitá kontrola čehokoli – stažený soubor, flashka, příloha':
        'Instant scan of anything – a downloaded file, USB drive, attachment',
    'Automatické aktualizace vypnuty.':
        'Automatic updates turned off.',
    'Skrýt pokročilá nastavení jádra ClamAV':
        'Hide advanced ClamAV engine settings',
    'Podle systému':
        'System default',
    'verze {version}':
        'version {version}',
    '{total} signatur':
        '{total} signatures',
    'po':
        'Mon',
    'út':
        'Tue',
    'st':
        'Wed',
    'čt':
        'Thu',
    'pá':
        'Fri',
    'so':
        'Sat',
    'ne':
        'Sun',
}
