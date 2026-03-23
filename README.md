# Penetration Testing Writeups

> A curated collection of machine writeups from **Offsec Proving Grounds** and **TryHackMe**, organized using a consistent methodology:
>
> **Recon → Scanning → Enumeration → Exploitation → Privilege Escalation → Root/Administrator**

---

## 📁 Repository Structure

```
pentest-writeups/
├── README.md
├── Offsec-Proving-Grounds/
│   ├── 48 machine writeups
└── TryHackMe/
    └── 34 machine writeups
```

---

## 🗂️ Writeup Template Structure

Each writeup follows this standardized format:

| Section | Description |
|---------|-------------|
| **1. Recon** | Target info — IP, hostname, OS, credentials found |
| **2. Scanning** | Full Nmap output + open ports summary |
| **3. Enumeration** | Service-by-service enumeration, web fuzzing, SMB, FTP, etc. |
| **4. Exploitation** | Initial foothold — CVEs, default creds, RCE, file upload, etc. |
| **5. Privilege Escalation** | Local privesc — SUID, sudo, cron, misconfigs, tokens |
| **6. Root/Administrator** | Proof — `uid=0(root)` or `nt authority\system` |

---

## 🔴 Offsec Proving Grounds

**48 machines** | Platform: [Offsec Proving Grounds](https://www.offensive-security.com/labs/)

| # | Machine | Writeup |
|---|---------|---------|
| 01 | AMATERASU | [📄 View Writeup](Offsec-Proving-Grounds/01-AMATERASU.md) |
| 02 | LOLY | [📄 View Writeup](Offsec-Proving-Grounds/02-LOLY.md) |
| 03 | POTATO | [📄 View Writeup](Offsec-Proving-Grounds/03-POTATO.md) |
| 04 | STAPLER | [📄 View Writeup](Offsec-Proving-Grounds/04-STAPLER.md) |
| 05 | BBSCUTE | [📄 View Writeup](Offsec-Proving-Grounds/05-BBSCUTE.md) |
| 06 | GAARA | [📄 View Writeup](Offsec-Proving-Grounds/06-GAARA.md) |
| 07 | BLOGGER | [📄 View Writeup](Offsec-Proving-Grounds/07-BLOGGER.md) |
| 08 | FUNBOXEASYENUM | [📄 View Writeup](Offsec-Proving-Grounds/08-FUNBOXEASYENUM.md) |
| 09 | GLASGOWSMILE | [📄 View Writeup](Offsec-Proving-Grounds/09-GLASGOWSMILE.md) |
| 10 | OCHIMA | [📄 View Writeup](Offsec-Proving-Grounds/10-OCHIMA.md) |
| 11 | COCKPIT | [📄 View Writeup](Offsec-Proving-Grounds/11-COCKPIT.md) |
| 12 | PYLOADER | [📄 View Writeup](Offsec-Proving-Grounds/12-PYLOADER.md) |
| 13 | CLUE | [📄 View Writeup](Offsec-Proving-Grounds/13-CLUE.md) |
| 14 | MZEEAV | [📄 View Writeup](Offsec-Proving-Grounds/14-MZEEAV.md) |
| 15 | POSTFISH | [📄 View Writeup](Offsec-Proving-Grounds/15-POSTFISH.md) |
| 16 | ROQUEFORT | [📄 View Writeup](Offsec-Proving-Grounds/16-ROQUEFORT.md) |
| 17 | FLU | [📄 View Writeup](Offsec-Proving-Grounds/17-FLU.md) |
| 18 | PC | [📄 View Writeup](Offsec-Proving-Grounds/18-PC.md) |
| 19 | QUACKERJACK | [📄 View Writeup](Offsec-Proving-Grounds/19-QUACKERJACK.md) |
| 20 | SORCERER | [📄 View Writeup](Offsec-Proving-Grounds/20-SORCERER.md) |
| 21 | EXFILTRATED | [📄 View Writeup](Offsec-Proving-Grounds/21-EXFILTRATED.md) |
| 22 | PEPPO | [📄 View Writeup](Offsec-Proving-Grounds/22-PEPPO.md) |
| 23 | BULLYBOX | [📄 View Writeup](Offsec-Proving-Grounds/23-BULLYBOX.md) |
| 24 | ASTRONAUT | [📄 View Writeup](Offsec-Proving-Grounds/24-ASTRONAUT.md) |
| 25 | CLAMAV | [📄 View Writeup](Offsec-Proving-Grounds/25-CLAMAV.md) |
| 26 | PELICAN | [📄 View Writeup](Offsec-Proving-Grounds/26-PELICAN.md) |
| 27 | PAYDAY | [📄 View Writeup](Offsec-Proving-Grounds/27-PAYDAY.md) |
| 28 | SNOOKUMS | [📄 View Writeup](Offsec-Proving-Grounds/28-SNOOKUMS.md) |
| 29 | BRATARINA | [📄 View Writeup](Offsec-Proving-Grounds/29-BRATARINA.md) |
| 30 | PEBBLES | [📄 View Writeup](Offsec-Proving-Grounds/30-PEBBLES.md) |
| 31 | NIBBLES | [📄 View Writeup](Offsec-Proving-Grounds/31-NIBBLES.md) |
| 32 | HETEMIT | [📄 View Writeup](Offsec-Proving-Grounds/32-HETEMIT.md) |
| 33 | ZENPHOTO | [📄 View Writeup](Offsec-Proving-Grounds/33-ZENPHOTO.md) |
| 34 | NUKEM | [📄 View Writeup](Offsec-Proving-Grounds/34-NUKEM.md) |
| 35 | ZIPPER | [📄 View Writeup](Offsec-Proving-Grounds/35-ZIPPER.md) |
| 36 | XPOSEDAPI | [📄 View Writeup](Offsec-Proving-Grounds/36-XPOSEDAPI.md) |
| 37 | LAVITA | [📄 View Writeup](Offsec-Proving-Grounds/37-LAVITA.md) |
| 38 | EXTPLORER | [📄 View Writeup](Offsec-Proving-Grounds/38-EXTPLORER.md) |
| 39 | LEVRAM | [📄 View Writeup](Offsec-Proving-Grounds/39-LEVRAM.md) |
| 40 | HAWAT | [📄 View Writeup](Offsec-Proving-Grounds/40-HAWAT.md) |
| 41 | WALLA | [📄 View Writeup](Offsec-Proving-Grounds/41-WALLA.md) |
| 42 | WOMBO | [📄 View Writeup](Offsec-Proving-Grounds/42-WOMBO.md) |
| 43 | APEX | [📄 View Writeup](Offsec-Proving-Grounds/43-APEX.md) |
| 44 | FANATASTIC | [📄 View Writeup](Offsec-Proving-Grounds/44-FANATASTIC.md) |
| 45 | SYBARIS | [📄 View Writeup](Offsec-Proving-Grounds/45-SYBARIS.md) |
| 46 | MARKETING | [📄 View Writeup](Offsec-Proving-Grounds/46-MARKETING.md) |
| 47 | HUNIT | [📄 View Writeup](Offsec-Proving-Grounds/47-HUNIT.md) |
| 48 | READYS | [📄 View Writeup](Offsec-Proving-Grounds/48-READYS.md) |

---

## 🟢 TryHackMe

**34 machines** | Platform: [TryHackMe](https://tryhackme.com)

| Machine | Platform Link | Writeup |
|---------|--------------|---------|
| ALFRED | [🔗 Room](https://tryhackme.com/room/alfred) | [📄 View Writeup](TryHackMe/ALFRED.md) |
| ALLSIGNSPOINT2PWNAGE | [🔗 Room](https://tryhackme.com/room/allsigns) | [📄 View Writeup](TryHackMe/ALLSIGNSPOINT2PWNAGE.md) |
| ANTHEM | [🔗 Room](https://tryhackme.com/room/anthem) | [📄 View Writeup](TryHackMe/ANTHEM.md) |
| ATTACKING-KERBEROS | [🔗 Room](https://tryhackme.com/room/attackingkerberos) | [📄 View Writeup](TryHackMe/ATTACKING-KERBEROS.md) |
| ATTACKTIVE-DIRECTORY | [🔗 Room](https://tryhackme.com/room/attacktivedirectory) | [📄 View Writeup](TryHackMe/ATTACKTIVE-DIRECTORY.md) |
| BLUEPRINT | [🔗 Room](https://tryhackme.com/room/blueprint) | [📄 View Writeup](TryHackMe/BLUEPRINT.md) |
| BOILERCTF | [🔗 Room](https://tryhackme.com/room/boilerctf2) | [📄 View Writeup](TryHackMe/BOILERCTF.md) |
| CMESS | [🔗 Room](https://tryhackme.com/room/cmess) | [📄 View Writeup](TryHackMe/CMESS.md) |
| CYBERLENS | [🔗 Room](https://tryhackme.com/room/cyberlens) | [📄 View Writeup](TryHackMe/CYBERLENS.md) |
| DAILYBUGLE | [🔗 Room](https://tryhackme.com/room/dailybugle) | [📄 View Writeup](TryHackMe/DAILYBUGLE.md) |
| ENTERPRISE | [🔗 Room](https://tryhackme.com/room/enterprise) | [📄 View Writeup](TryHackMe/ENTERPRISE.md) |
| GAMEZONE | [🔗 Room](https://tryhackme.com/room/gamezone) | [📄 View Writeup](TryHackMe/GAMEZONE.md) |
| HACK-SMARTER-SECURITY | [🔗 Room](https://tryhackme.com/room/hacksmartersecurity) | [📄 View Writeup](TryHackMe/HACK-SMARTER-SECURITY.md) |
| HACKPARK | [🔗 Room](https://tryhackme.com/room/hackpark) | [📄 View Writeup](TryHackMe/HACKPARK.md) |
| INTERNAL | [🔗 Room](https://tryhackme.com/room/internal) | [📄 View Writeup](TryHackMe/INTERNAL.md) |
| KENOBI | [🔗 Room](https://tryhackme.com/room/kenobi) | [📄 View Writeup](TryHackMe/KENOBI.md) |
| LAZYADMIN | [🔗 Room](https://tryhackme.com/room/lazyadmin) | [📄 View Writeup](TryHackMe/LAZYADMIN.md) |
| MR-ROBOT | [🔗 Room](https://tryhackme.com/room/mrrobot) | [📄 View Writeup](TryHackMe/MR-ROBOT.md) |
| RELEVANT | [🔗 Room](https://tryhackme.com/room/relevant) | [📄 View Writeup](TryHackMe/RELEVANT.md) |
| RESET | [🔗 Room](https://tryhackme.com/room/resetui) | [📄 View Writeup](TryHackMe/RESET.md) |
| RETRO | [🔗 Room](https://tryhackme.com/room/retro) | [📄 View Writeup](TryHackMe/RETRO.md) |
| ROOTME | [🔗 Room](https://tryhackme.com/room/rootme) | [📄 View Writeup](TryHackMe/ROOTME.md) |
| SILVERPLATTER | [🔗 Room](https://tryhackme.com/room/silverplatter) | [📄 View Writeup](TryHackMe/SILVERPLATTER.md) |
| SKYNET | [🔗 Room](https://tryhackme.com/room/skynet) | [📄 View Writeup](TryHackMe/SKYNET.md) |
| STEELMOUNTAIN-WINDOWS | [🔗 Room](https://tryhackme.com/room/steelmountain) | [📄 View Writeup](TryHackMe/STEELMOUNTAIN-WINDOWS.md) |
| THOMPSON | [🔗 Room](https://tryhackme.com/room/thompson) | [📄 View Writeup](TryHackMe/THOMPSON.md) |
| TOMGHOST | [🔗 Room](https://tryhackme.com/room/tomghost) | [📄 View Writeup](TryHackMe/TOMGHOST.md) |
| ULTRATECH | [🔗 Room](https://tryhackme.com/room/ultratech) | [📄 View Writeup](TryHackMe/ULTRATECH.md) |
| VULNETACTIVE | [🔗 Room](https://tryhackme.com/room/vulnnetactive) | [📄 View Writeup](TryHackMe/VULNETACTIVE.md) |
| WEASEL | [🔗 Room](https://tryhackme.com/room/weasel) | [📄 View Writeup](TryHackMe/WEASEL.md) |
| WONDERLAND | [🔗 Room](https://tryhackme.com/room/wonderland) | [📄 View Writeup](TryHackMe/WONDERLAND.md) |
| YEAROFTHEJELLYFISH | [🔗 Room](https://tryhackme.com/room/yearofthejellyfish) | [📄 View Writeup](TryHackMe/YEAROFTHEJELLYFISH.md) |
| YEAROFTHEOWL | [🔗 Room](https://tryhackme.com/room/yearoftheowl) | [📄 View Writeup](TryHackMe/YEAROFTHEOWL.md) |
| ZENO | [🔗 Room](https://tryhackme.com/room/zeno) | [📄 View Writeup](TryHackMe/ZENO.md) |

---

## 📊 Stats

| Platform | Machines |
|----------|----------|
| Offsec Proving Grounds | 48 |
| TryHackMe | 34 |
| **Total** | **82** |

---

## 🛠️ Tools Referenced Across Writeups

**Scanning & Recon:** `nmap` · `whatweb` · `curl`

**Web Fuzzing:** `gobuster` · `ffuf` · `dirsearch`

**Exploitation:** `metasploit` · `searchsploit` · `msfvenom` · `revshells.com`

**Post-Exploitation:** `linpeas` · `winpeas` · `pspy` · `GTFOBins`

**Active Directory:** `impacket` · `kerbrute` · `enum4linux` · `CrackMapExec/NetExec` · `Bloodhound`

**Password Attacks:** `hydra` · `hashcat` · `john`

---

*All writeups are for educational purposes. Machines are legally accessible lab environments.*