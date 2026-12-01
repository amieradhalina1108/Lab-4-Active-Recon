
# Lab 4: Active Footprinting — vulnbank.org

**Name:** Amiera Dhalina Binti Hami Fazli
**Class:** L01-B01
**Scan date:** 19/11/2026 (22:14 MYT)

A non-intrusive active footprinting exercise against the public domain **vulnbank.org**, covering host discovery, DNS resolution, and service/version enumeration on ports 80 and 443, performed strictly within ethical scanning boundaries.

## Introduction

This lab report documents a non-intrusive active footprinting assessment performed against the public domain **vulnbank.org** as part of coursework exercises. The goal is to verify host reachability, inspect DNS resolution behavior, confirm local attacker network configuration, and identify active web services and response headers on ports `80/tcp` and `443/tcp` while staying strictly within ethical scanning boundaries.

Key activities covered in this report include:

- **Reachability & DNS Resolution:** Using `ping` and `nslookup` to verify connectivity and observe multiple IPv4/IPv6 records indicating edge proxy or CDN infrastructure.
- **Attacker Host Verification:** Checking system time, interface addressing, and routing (`date`, `ip -br addr`, `ip route`) on Kali Linux prior to scanning.
- **Service & Banner Enumeration:** Running targeted `nmap` (`-sV -Pn -p 80,443`) scans and `curl -I` header checks to identify active HTTP/HTTPS services and observe Cloudflare edge proxy behavior.
- **Findings Analysis & Defensive Context:** Summarizing open ports, confidence levels, footprinting limitations behind a reverse proxy, and baseline web transport hardening practices.

---

## Table of Contents

1. [Target Setup (Victim)](#1-target-setup-victim)
2. [Own Host (Attacker)](#2-own-host-attacker)
3. [Discovery: Host and DNS Resolution](#3-discovery-host-and-dns-resolution)
4. [Services and Interpretation](#4-services-and-interpretation)
5. [Findings Table and Analysis](#findings-table-and-analysis)
6. [Limitations](#5-limitations)
7. [Scope and Ethics](#6-scope-and-ethics)

---

## 1. Target Setup (Victim)

| Item | Detail |
|---|---|
| Target Domain | `vulnbank.org` |
| Resolved IP | `172.67.134.11` (and alternative Cloudflare IPs: `104.21.5.243`, plus IPv6 addresses) |
| Platform / Infrastructure | Cloudflare Web Proxy / CDN |
| Protocols Tested | HTTP (80/tcp), HTTPS (443/tcp) |

The target is a public web application protected and proxied via Cloudflare infrastructure — meaning any scan results reflect Cloudflare's edge, not necessarily the real backend server.

### Step 1 — Confirm the host is reachable and resolve its DNS records

```bash
ping -c 3 vulnbank.org
nslookup vulnbank.org
```

**What is the output?**
`ping -c 3` sends 3 ICMP echo requests to confirm the host is alive and measure round-trip latency — here, 3/3 packets received with 0% loss, confirming `vulnbank.org` is reachable. `nslookup` then queries DNS to resolve the domain name to its IP addresses, returning **multiple IPv4 and IPv6 addresses** (`172.67.134.11`, `104.21.5.243`, plus two IPv6 ranges). Having more than one IP for a single domain is a strong indicator of a **CDN/reverse-proxy setup** (in this case, Cloudflare) rather than a single dedicated server.

![ping and nslookup results for vulnbank.org](Screenshots/ss1.png)

---

## 2. Own Host (Attacker)

| Item | Detail |
|---|---|
| OS | Kali Linux 2025.3 (VirtualBox) |
| Interface | `eth0` |
| IP address | NAT / Internet-routable interface (configured via Kali Linux) |
| Username | `miera@kali` |

### Step 2 — Confirm attacker machine's own time, IP, and routing

```bash
date
ip -br addr
ip route
```

**What is the output?**
`date` confirms the system clock (used to timestamp the scan). `ip -br addr` lists network interfaces in brief form — `eth0` is `UP` with IP `10.0.2.15/24` (a NAT address assigned by VirtualBox), alongside its IPv6 link-local addresses. `ip route` shows the default gateway (`10.0.2.2`) and local subnet route, confirming the attacker machine can reach the internet through NAT before scanning begins.

![date, ip -br addr, and ip route output on the attacker machine](Screenshots/ss2.png)

---

## 3. Discovery: Host and DNS Resolution

**Command:**
```bash
nmap -sV -Pn -p 80,443 vulnbank.org
```

**What is the output?**
`-sV` enables service/version detection, `-Pn` skips the host-discovery ping (treating the host as online regardless, useful when ICMP is filtered), and `-p 80,443` restricts the scan to just the two web ports in scope. The scan confirms the host is up and resolves `vulnbank.org` to `172.67.134.11`, while also listing the other Cloudflare addresses as "not scanned."

| Target Host | Resolved IP / Details | Interpretation |
|---|---|---|
| vulnbank.org | 172.67.134.11 | Cloudflare proxy edge node representing the target application |

![nmap -sV -Pn -p 80,443 scan of vulnbank.org](Screenshots/ss3.png)

---

## 4. Services and Interpretation

**Commands executed:**
```bash
curl -I http://vulnbank.org
nmap -sV -Pn -p 80,443 vulnbank.org
```

**What is the output?**
`curl -I` sends a HEAD request and returns only the HTTP response headers — here showing `HTTP/1.1 200 OK`, served by `Server: cloudflare`, with a `cf-cache-status`, `CF-RAY` trace ID, and an `alt-svc` header advertising HTTP/3 support. Re-running `nmap -sV -Pn -p 80,443` confirms both ports are open and both are fingerprinted as **Cloudflare http proxy** rather than a specific origin web server (Apache/Nginx), since Cloudflare terminates and re-proxies the connection at its edge.

![curl -I headers and a repeat nmap scan confirming Cloudflare proxy on 80/443](Screenshots/ss4.png)

---

## Findings Table and Analysis

| Port | State | Service/Version | Source | Timestamp | Interpretation | Confidence |
|---|---|---|---|---|---|---|
| 80/tcp | open | Cloudflare http proxy | `nmap -sV`, `curl -I` | 19/11/2026 22:14 MYT | HTTP web service is active. Requests are handled and proxied by Cloudflare edge servers. Returns HTTP 200 OK with dynamic caching status. | High |
| 443/tcp | open | ssl/http Cloudflare http proxy | `nmap -sV` | 19/11/2026 22:14 MYT | HTTPS secure web service is active via SSL/TLS, supporting modern protocols like HTTP/3 (`alt-svc`). | High |

### Analysis

- The target exposes two core web ports (80/HTTP and 443/HTTPS), both managed behind Cloudflare's reverse proxy/CDN.
- Because of the proxy layer, the underlying origin server software (such as the actual Apache or Nginx version behind Cloudflare) is hidden from direct external footprinting.
- The presence of the `alt-svc` header indicates support for faster encrypted protocols (HTTP/3).

### Suggested Defensive Improvements

- Ensure strict redirection from HTTP (port 80) to HTTPS (port 443) using permanent redirects (HTTP 301).
- Enforce HSTS (HTTP Strict Transport Security) headers to prevent protocol downgrade attacks.
- Maintain WAF (Web Application Firewall) rules and rate-limiting at the edge proxy level.

---

## 5. Limitations

- Scanning was restricted strictly to ports 80 and 443 to maintain ethical boundaries when assessing a public domain.
- The service banners and versions detected (Cloudflare http proxy) reflect the edge proxy infrastructure rather than the backend origin server.
- Results represent a single snapshot in time.
- No vulnerability exploitation, directory fuzzing, or intrusive testing was performed.

## 6. Scope and Ethics

All active footprinting activities were carried out non-intrusively and restricted solely to banner-grabbing and port state verification on `vulnbank.org` for educational lab requirements, without causing any disruption to service availability.

---

### Tools Used

- `ping` — host reachability and latency check
- `nslookup` — DNS resolution
- `ip` (`ip -br addr`, `ip route`) — attacker host network configuration
- `nmap` (`-sV -Pn`) — service/version detection without host-discovery ping
- `curl -I` — HTTP header/banner grabbing

---

