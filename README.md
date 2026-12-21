<h1 align="center">🦉 OSurge</h1>

<p align="center"><b>Advanced Packet Crafter</b><br/>
ICMP · TCP · UDP crafting · traceroute · latency · firewall-rule validation · SAFE by default</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OAttack-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--2.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED NETWORK TESTING ONLY.** OSurge ships in **SAFE (dry-run)**
> mode: packets are built and summarised but **not** put on the wire. Live
> transmission requires **both** `--i-am-authorized` **and** a typed interactive
> confirmation. Use only on networks you own or are explicitly permitted to test.

## 📌 Overview

OSurge is an **ICMP / TCP / UDP packet crafter** with traceroute, latency
measurement and firewall-rule validation. It prefers a **Scapy** engine and
falls back to a hand-built **raw-socket** path when Scapy is unavailable. Every
transmission runs through a **SAFE-MODE guard**: by default packets are
constructed and summarised only, and live injection stays disabled until you
explicitly unlock it. It offers an interactive lab (ICMP / TCP / UDP / flood /
traceroute / port sweep) and a full CLI.

## 💭 Why I built this

Packet crafters are sharp tools — and most of them will happily flood a
production network the instant you fat-finger a flag. I wanted one that is safe
to explore and demo by default: it builds the exact packet, shows you the
summary, and refuses to transmit until you prove intent twice. That makes it
usable for learning, for validating firewall rules in a lab, and for authorised
testing, without being a foot-gun.

## ✨ Features

- **Craft** — ICMP, TCP (flag control), UDP packets with TTL / size / source / interval control
- **Measure** — latency, traceroute, port sweep
- **Validate** — firewall-rule behaviour from crafted probes
- **Engines** — Scapy preferred, raw-socket fallback
- **SAFE by default** — dry-run summaries; live TX gated behind `--i-am-authorized` + typed confirmation
- Interactive lab + full CLI, session history, offline self-test

## 📥 Install

```bash
git clone https://github.com/owlsecx/OSurge.git
cd OSurge
pip install .              # installs the `OSurge` command
pip install '.[scapy]'     # add Scapy for the preferred engine
# or: python3 -m osurge
```

Scapy is optional but recommended; without it OSurge uses a raw-socket engine.
Sending packets requires **root**.

## 🚀 Usage

```bash
OSurge                                   # interactive lab (SAFE dry-run)
OSurge --target 192.0.2.10 --mode icmp --count 4
OSurge --target 192.0.2.10 --mode tcp --port 443 --flags S
OSurge --self-test                       # offline self-test
sudo OSurge --target 192.0.2.10 --mode icmp --i-am-authorized   # live (gated)
OSurge --version
```

## 🗂️ Project layout

A Python package (`osurge/`): `deps`, `safe_tx`, `colours`, `constants`,
`logging_setup`, `banner`, `help_text`, `ui`, `helpers`, `models`, `history`,
`engine`, `modules`, `self_test`, `cli`, `menu`, `dispatch` and `entry_point`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-2.0](LICENSE).
