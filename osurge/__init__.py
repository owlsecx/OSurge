# OSurge — Advanced Packet Crafter
# ICMP / TCP / UDP packet crafting, traceroute, latency measurement and
# firewall-rule validation, with a Scapy engine and a raw-socket fallback.
# Ships SAFE (dry-run) by default: packets are built and summarised but not put
# on the wire — live transmission requires BOTH --i-am-authorized and a typed
# interactive confirmation. Authorised network testing only.

__version__ = "1.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-2.0"
