<h1 align="center">🦉 OSurge</h1>

<p align="center"><b>Advanced Packet Crafter</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OAttack%20%20%2F%20%20Offensive-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--2.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OSurge/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use OSurge only on systems and networks you own
> or have explicit written permission to test. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OSurge is fully open source.** The complete source code is published in
> this repository under the GNU GPL-2.0. Nothing is hidden: read it, build it, audit it.

OSurge is an advanced packet crafter for ICMP, TCP and UDP that supports traceroute, latency measurement, port sweeps and firewall-rule validation. It prefers Scapy and falls back to raw sockets. Live transmission stays locked until you pass `--i-am-authorized`; otherwise packets are built and summarised only.

---

## 💭 Why I built this

Crafting one-off packets for latency and firewall checks kept turning into a pile of one-liners. OSurge puts ICMP / TCP / UDP / traceroute / sweep behind one menu with a hard dry-run default.

— Khaled.s.Haddad

---
## ✨ Features

- Craft ICMP, TCP and UDP packets with control over port, count, size, TTL, flags and interval
- Traceroute, latency measurement and TCP SYN port-sweep workflows
- Scapy-preferred engine with a raw-socket fallback when Scapy is absent
- SAFE dry-run by default; live TX requires `--i-am-authorized`
- Configurable source address and timeout, with an optional flood mode
- Interactive menu (ICMP / TCP / UDP / Flood / Traceroute / Port Sweep / History) plus CLI
- `--self-test` builds packets offline and never transmits

---

## ⚙️ Requirements

- **Linux**
- From source: Python 3.8+ and [Scapy](https://scapy.net/) (`pip install scapy`)
- Live capture / raw sockets typically need **root** (`sudo`)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OSurge` from the
[v1.0 release](https://github.com/owlsecx/OSurge/releases/tag/v1.0):

```bash
chmod +x OSurge
sudo ./OSurge
```

**From source:**

```bash
git clone https://github.com/owlsecx/OSurge.git
cd OSurge
pip install scapy
sudo python3 OSurge.py
```

---

## 🚀 Usage

Launch with no arguments for the interactive menu (SAFE-MODE until unlocked), or drive it from the CLI:

```bash
sudo ./OSurge
sudo ./OSurge --target 10.0.0.5 --mode icmp --count 4 --i-am-authorized
sudo ./OSurge --target 10.0.0.5 --mode tcp --port 443 --flags S --i-am-authorized
sudo ./OSurge --target 10.0.0.5 --mode udp --port 53 --size 128 --ttl 32 --i-am-authorized
./OSurge --self-test
./OSurge --help
```

---

## 🗂️ Project layout

```
OSurge.py     single-file source (packet crafter + interactive menu)
LICENSE        GNU GPL-2.0 (verbatim)
```

---

## 🔍 Transparency

OSurge is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
This tool links against [Scapy](https://scapy.net/) (GPL-2.0), so the tool as a
whole is distributed under GPL-2.0.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OSurge/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OSurge is part of the **OwlSec Toolkit**: 275+ original security and privacy
tools, shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v2.0](LICENSE).

This tool links against Scapy (GPL-2.0), so the tool as a whole is distributed
under GPL-2.0. Its full source code is published in this repository (`OSurge.py`).

> Other OwlSec tools are separate, independent programs and remain under their
> own licences. This licence applies only to this repository.
