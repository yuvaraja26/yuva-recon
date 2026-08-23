# YuvaRecon

<p align="center">

```text
██╗   ██╗██╗   ██╗██╗   ██╗ █████╗ ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗
╚██╗ ██╔╝██║   ██║██║   ██║██╔══██╗██╔══██╗██╔════╝██╔═══██╗██╔══██╗████╗  ██║
 ╚████╔╝ ██║   ██║██║   ██║███████║██████╔╝█████╗  ██║   ██║██████╔╝██╔██╗ ██║
  ╚██╔╝  ██║   ██║╚██╗ ██╔╝██╔══██║██╔══██╗██╔══╝  ██║   ██║██╔══██╗██║╚██╗██║
   ██║   ╚██████╔╝ ╚████╔╝ ██║  ██║██║  ██║███████╗╚██████╔╝██║  ██║██║ ╚████║
   ╚═╝    ╚═════╝   ╚═══╝  ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═══╝
```

### Modular Reconnaissance & Attack-Surface Discovery Framework

**One command. Multi-stage reconnaissance. Unified results.**

[![Version](https://img.shields.io/badge/version-2.0.0-blueviolet?style=for-the-badge)](https://github.com/yuvaraja26/yuva-recon)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue?style=for-the-badge\&logo=python\&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/platform-Kali%20Linux-557C94?style=for-the-badge\&logo=kalilinux\&logoColor=white)](https://www.kali.org/)
[![License](https://img.shields.io/badge/license-MIT-green?style=for-the-badge)](LICENSE)

</p>

---

## Overview

**YuvaRecon** is a modular reconnaissance and attack-surface discovery framework built for **authorized penetration testing, bug bounty research, security assessments, and cybersecurity education**.

Instead of manually executing and correlating dozens of reconnaissance utilities, YuvaRecon provides a unified CLI that orchestrates multiple industry-standard security tools through a structured reconnaissance pipeline.

The framework combines:

* Passive reconnaissance
* Active reconnaissance
* Subdomain discovery
* DNS intelligence
* Infrastructure enumeration
* Port and service discovery
* Technology fingerprinting
* Web crawling
* JavaScript intelligence
* Parameter discovery
* Exposure detection
* Security-header analysis
* Cloud asset identification
* Subdomain takeover checks
* Administrative surface discovery
* Screenshot collection
* Asset prioritization
* Historical scan comparison

YuvaRecon follows a **Tool-First + Native Python Fallback** architecture. External tools are preferred when available, while selected modules can fall back to Python-based implementations when dependencies are unavailable.

> **YuvaRecon is designed to reduce reconnaissance overhead and turn fragmented tool output into a structured attack-surface dataset.**

---

# ✨ Why YuvaRecon?

Traditional reconnaissance often looks like:

```text
subfinder
   ↓
httpx
   ↓
nmap
   ↓
katana
   ↓
gau
   ↓
nuclei
   ↓
manual correlation
   ↓
more tools
   ↓
manual prioritization
```

YuvaRecon attempts to turn that workflow into:

```text
                         TARGET
                           │
                           ▼
                  ┌─────────────────┐
                  │  Asset Discovery │
                  └────────┬────────┘
                           │
                           ▼
                  ┌─────────────────┐
                  │  Live Host Probe │
                  └────────┬────────┘
                           │
            ┌──────────────┼──────────────┐
            ▼              ▼              ▼
         DNS/ASN       PORT/SERVICE     TECH/WAF
            │              │              │
            └──────────────┼──────────────┘
                           ▼
                    URL DISCOVERY
                           │
              ┌────────────┼────────────┐
              ▼            ▼            ▼
          PARAMETERS       JS       HISTORICAL
              │            │            │
              └────────────┼────────────┘
                           ▼
                  EXPOSURE ANALYSIS
                           │
            ┌──────────────┼──────────────┐
            ▼              ▼              ▼
         SECRETS       TAKEOVER        ADMIN
            │              │              │
            └──────────────┼──────────────┘
                           ▼
                  ASSET PRIORITIZATION
                           │
                           ▼
                     FINAL RESULTS
```

---

# 🚀 Core Capabilities

| Capability                 | Description                                                |
| -------------------------- | ---------------------------------------------------------- |
| 🔎 Subdomain Discovery     | Enumerates subdomains using multiple discovery engines     |
| 🌐 Live Host Detection     | Identifies responsive HTTP/HTTPS services                  |
| 🧬 DNS Intelligence        | Collects and analyzes DNS records                          |
| 🛰️ ASN Mapping            | Maps infrastructure and network ownership                  |
| 🔌 Port Scanning           | Identifies exposed ports and services                      |
| 🧩 Technology Detection    | Fingerprints frameworks, servers and WAFs                  |
| 🕷️ Web Crawling           | Collects URLs from active and passive sources              |
| 🎛️ Parameter Discovery    | Extracts query parameters and attack-surface inputs        |
| 📜 JavaScript Intelligence | Extracts endpoints and references from JavaScript          |
| 🔐 Exposure Detection      | Identifies potential exposed secrets and misconfigurations |
| 🛡️ Security Headers       | Evaluates important HTTP security headers                  |
| ☁️ Cloud Detection         | Identifies cloud-hosted assets and endpoints               |
| 🎯 Takeover Detection      | Performs subdomain takeover fingerprinting                 |
| 🔑 Admin Discovery         | Identifies potentially interesting administrative paths    |
| 📸 Screenshots             | Captures visual snapshots of discovered web assets         |
| 📊 Prioritization          | Assigns risk-oriented priorities to discovered assets      |
| 🔄 Historical Tracking     | Compares current reconnaissance with previous scans        |

---

# 🏗️ Architecture

YuvaRecon is organized around a modular execution architecture.

```text
                         ┌─────────────────────┐
                         │    CLI Controller    │
                         └──────────┬──────────┘
                                    │
                                    ▼
                         ┌─────────────────────┐
                         │   Scan Orchestrator │
                         └──────────┬──────────┘
                                    │
             ┌──────────────────────┼──────────────────────┐
             │                      │                      │
             ▼                      ▼                      ▼
      ┌─────────────┐       ┌─────────────┐       ┌─────────────┐
      │   Passive   │       │    Active   │       │  Analysis   │
      │ Recon       │       │ Recon       │       │  Modules    │
      └──────┬──────┘       └──────┬──────┘       └──────┬──────┘
             │                     │                     │
             ▼                     ▼                     ▼
       Discovery Layer       Enumeration Layer     Intelligence
             │                     │                     │
             └─────────────────────┼─────────────────────┘
                                   ▼
                         ┌─────────────────────┐
                         │ Result Normalizer   │
                         └──────────┬──────────┘
                                    │
                                    ▼
                         ┌─────────────────────┐
                         │ Prioritization      │
                         │ Engine              │
                         └──────────┬──────────┘
                                    │
                                    ▼
                         ┌─────────────────────┐
                         │ Results / Artifacts │
                         └─────────────────────┘
```

---

# 🔬 Reconnaissance Pipeline

YuvaRecon organizes reconnaissance into **17 modular phases**.

```text
01  Subdomain Discovery
        ↓
02  Live Host Discovery
        ↓
03  DNS Intelligence
        ↓
04  ASN & Infrastructure
        ↓
05  Port & Service Discovery
        ↓
06  Technology Fingerprinting
        ↓
07  URL Collection
        ↓
08  Parameter Discovery
        ↓
09  JavaScript Intelligence
        ↓
10  Exposure & Secret Detection
        ↓
11  Security Header Analysis
        ↓
12  Cloud Asset Identification
        ↓
13  Favicon Intelligence
        ↓
14  Subdomain Takeover Checks
        ↓
15  Administrative Surface Discovery
        ↓
16  Screenshot Collection
        ↓
17  Historical Comparison
        ↓
        Asset Prioritization
```

---

# 🧩 Module Matrix

|  # | Module                    | Identifier    | Primary Integrations                           | Output             |
| -: | ------------------------- | ------------- | ---------------------------------------------- | ------------------ |
| 01 | Subdomain Discovery       | `subdomains`  | subfinder, amass, assetfinder, findomain, dnsx | `subdomains.txt`   |
| 02 | Live Host Discovery       | `live_hosts`  | httpx                                          | `live.txt`         |
| 03 | DNS Intelligence          | `dns`         | dnsx, dnspython                                | `dns-info.txt`     |
| 04 | ASN & Infrastructure      | `asn`         | Team Cymru, BGPView                            | `asn.txt`          |
| 05 | Port & Service Scan       | `ports`       | masscan, nmap                                  | `ports.txt`        |
| 06 | Technology Fingerprinting | `tech`        | WhatWeb, Wafw00f, httpx                        | `technologies.txt` |
| 07 | URL Collection            | `urls`        | Katana, Gospider, Hakrawler, GAU, Wayback      | `urls.txt`         |
| 08 | Parameter Collection      | `params`      | URL parsing & deduplication                    | `params.txt`       |
| 09 | JavaScript Intelligence   | `javascript`  | Katana JS crawling                             | `javascript/`      |
| 10 | Exposure Detection        | `secrets`     | Nuclei, entropy/regex analysis                 | `secrets.txt`      |
| 11 | Security Headers          | `headers`     | HTTP analysis engine                           | `headers.txt`      |
| 12 | Cloud Identification      | `cloud`       | AWS/Azure/GCP/CDN fingerprints                 | `cloud-assets.txt` |
| 13 | Favicon Analysis          | `favicon`     | MMH3 fingerprinting                            | `favicon.txt`      |
| 14 | Takeover Detection        | `takeover`    | Subjack, Nuclei                                | `takeover.txt`     |
| 15 | Admin Surface Discovery   | `admin`       | Gobuster, FFUF                                 | `admin-panels.txt` |
| 16 | Screenshot Capture        | `screenshots` | GoWitness / browser automation                 | `screenshots/`     |
| 17 | Historical Tracking       | `historical`  | YuvaRecon diff engine                          | `changes.txt`      |

---

# 🛠️ Integrated Tooling

YuvaRecon can orchestrate a broad ecosystem of reconnaissance utilities.

### Discovery

```text
subfinder
amass
assetfinder
findomain
dnsx
```

### HTTP & Web Enumeration

```text
httpx
katana
gospider
hakrawler
gau
waybackurls
```

### Network Enumeration

```text
masscan
nmap
```

### Fingerprinting

```text
whatweb
wafw00f
httpx
```

### Vulnerability / Exposure Intelligence

```text
nuclei
subjack
```

### Content Discovery

```text
gobuster
ffuf
```

### Visualization

```text
gowitness
```

---

# 🛡️ Graceful Dependency Handling

A major design goal of YuvaRecon is to avoid making the entire reconnaissance pipeline dependent on a single external binary.

```text
                Execute Module
                      │
                      ▼
             Is external tool
                available?
                 /       \
               YES        NO
                │          │
                ▼          ▼
        Execute external   Native
             tool          Python
                │          │
                └────┬─────┘
                     ▼
              Normalize Output
                     │
                     ▼
              Continue Pipeline
```

This allows selected modules to maintain functionality even when optional external dependencies are unavailable.

---

# ⚡ Performance & Execution

YuvaRecon is designed around configurable execution parameters.

Example:

```bash
yuvarecon -d target.com \
  --full \
  -t 100 \
  --timeout 15 \
  --rate-limit 0.2
```

### Supported execution controls

| Option         | Purpose                              |
| -------------- | ------------------------------------ |
| `-t`           | Configure concurrency                |
| `--timeout`    | Configure request timeout            |
| `--rate-limit` | Control request frequency            |
| `--modules`    | Execute selected modules             |
| `--full`       | Run complete reconnaissance pipeline |
| `--resume`     | Continue an interrupted scan         |

---

# 📦 Installation

## Requirements

Recommended environment:

```text
OS       : Kali Linux / Debian-based Linux
Python   : 3.10+
Git      : Latest stable version
Go       : Recommended for Go-based tooling
RAM      : 4 GB+
Storage  : Depends on scan scope
```

---

## Clone Repository

```bash
git clone https://github.com/yuvaraja26/yuva-recon.git
cd yuva-recon
```

---

## Install Python Package

```bash
python3 -m pip install -e . --break-system-packages
```

For isolated environments, a virtual environment is recommended:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

---

# 🔧 External Dependencies

Install the recommended reconnaissance ecosystem:

```bash
sudo apt update

sudo apt install -y \
    nmap \
    masscan \
    whatweb \
    wafw00f \
    gobuster \
    ffuf
```

Install Go-based tools where required:

```bash
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/tomnomnom/waybackurls@latest
```

Ensure your Go binary directory is available in `PATH`.

---

# 🚀 Usage

## Full Reconnaissance

```bash
yuvarecon -d example.com --full
```

This executes the complete configured reconnaissance pipeline.

---

## Selective Reconnaissance

Run only selected modules:

```bash
yuvarecon \
  -d example.com \
  --modules subdomains,live_hosts,dns,ports,tech
```

---

## Web-Focused Recon

```bash
yuvarecon \
  -d example.com \
  --modules live_hosts,tech,urls,params,javascript,headers
```

---

## Infrastructure-Focused Recon

```bash
yuvarecon \
  -d example.com \
  --modules subdomains,dns,asn,ports
```

---

## Resume a Previous Scan

```bash
yuvarecon \
  -d example.com \
  --full \
  --resume
```

---

# 📁 Results & Artifacts

YuvaRecon stores scan artifacts in a structured directory.

```text
results/
└── example.com/
    │
    ├── .scan_meta.json
    ├── .yuvarecon_state.json
    │
    ├── subdomains.txt
    ├── live.txt
    ├── dns-info.txt
    ├── asn.txt
    ├── ports.txt
    ├── nmap-scan.txt
    ├── technologies.txt
    ├── urls.txt
    ├── params.txt
    ├── secrets.txt
    ├── nuclei-findings.txt
    ├── headers.txt
    ├── cloud-assets.txt
    ├── favicon.txt
    ├── takeover.txt
    ├── admin-panels.txt
    ├── priority-assets.txt
    ├── changes.txt
    │
    ├── javascript/
    │   ├── endpoints.txt
    │   └── *.js
    │
    └── screenshots/
        ├── index.txt
        └── *.png
```

---

# 🎯 Asset Prioritization

Reconnaissance produces large amounts of data. YuvaRecon includes a prioritization layer designed to help researchers identify potentially important assets.

### Risk tiers

| Tier        |   Score | Example Indicators                                             |
| ----------- | ------: | -------------------------------------------------------------- |
| 🔴 CRITICAL |  `≥ 80` | Strong exposure indicators, takeover signals, sensitive assets |
| 🟠 HIGH     | `50–79` | High-value technologies, multiple exposed services             |
| 🟡 MEDIUM   | `25–49` | Large web attack surface, missing security controls            |
| 🟢 LOW      |  `< 25` | Basic responsive assets                                        |

Output:

```text
priority-assets.txt
```

> **Important:** These scores are prioritization signals, not vulnerability confirmations. Findings should always be manually validated.

---

# 📊 Historical Tracking

YuvaRecon can compare reconnaissance results between assessments.

```text
Previous Scan
     │
     ▼
┌──────────────┐
│ Previous Data│
└──────┬───────┘
       │
       │ Compare
       ▼
┌──────────────┐
│ Current Data │
└──────┬───────┘
       │
       ▼
 New Assets
 Removed Assets
 Changed Services
 Changed Exposure
       │
       ▼
 changes.txt
```

This can help identify changes in an organization's external attack surface over time.

---

# 🔐 Security & Responsible Use

YuvaRecon is intended for:

* Authorized penetration testing
* Bug bounty programs
* Security research
* Defensive security assessments
* Laboratory environments
* Cybersecurity education

### Do not use YuvaRecon against systems without authorization.

You are responsible for ensuring that your reconnaissance activity complies with:

* Applicable laws
* Organizational policies
* Bug bounty program rules
* Scope restrictions
* Terms of service

YuvaRecon does **not** grant authorization to scan any system.

---

# ⚠️ Operational Considerations

Some modules perform active network interaction, including:

* Port scanning
* HTTP probing
* Web crawling
* Content discovery
* Screenshot capture
* Nuclei-based detection

These operations can generate significant traffic.

Always respect:

```text
Scope
Rate Limits
Program Rules
Network Policies
Authorization
```

For bug bounty programs, only target assets explicitly included in the program scope.

---

# 🧪 Example Workflow

A typical authorized assessment might look like:

```bash
# 1. Discover assets
yuvarecon -d target.com \
  --modules subdomains,dns,asn

# 2. Identify live infrastructure
yuvarecon -d target.com \
  --modules live_hosts,tech

# 3. Enumerate network services
yuvarecon -d target.com \
  --modules ports

# 4. Discover web attack surface
yuvarecon -d target.com \
  --modules urls,params,javascript

# 5. Analyze exposure
yuvarecon -d target.com \
  --modules secrets,headers,cloud,takeover

# 6. Generate complete assessment dataset
yuvarecon -d target.com --full
```

---

# 🧱 Project Structure

```text
yuva-recon/
│
├── yuvarecon/
│   ├── cli/
│   ├── core/
│   ├── modules/
│   ├── engines/
│   ├── fallbacks/
│   ├── utils/
│   └── __init__.py
│
├── assets/
├── configs/
├── results/
├── tests/
│
├── pyproject.toml
├── requirements.txt
├── LICENSE
└── README.md
```

> Adjust this section to match the actual repository structure before publishing.

---

# 🗺️ Roadmap

### v2.x

* [x] Modular reconnaissance pipeline
* [x] External tool orchestration
* [x] Python fallback architecture
* [x] Asset prioritization
* [x] Scan state persistence
* [x] Historical comparison
* [x] Structured result artifacts

### v3.x — Planned

* [ ] Centralized configuration system
* [ ] Improved result normalization
* [ ] JSON output mode
* [ ] SQLite-based scan database
* [ ] HTML reporting
* [ ] PDF report generation
* [ ] Improved API/endpoint intelligence
* [ ] Plugin architecture
* [ ] Distributed scan workers
* [ ] Web dashboard
* [ ] CI/CD integration
* [ ] Improved test coverage

---

# 🤝 Contributing

Contributions are welcome.

A typical contribution workflow:

```bash
git clone https://github.com/yuvaraja26/yuva-recon.git

cd yuva-recon

git checkout -b feature/new-module

# Make your changes

git add .

git commit -m "feat: add new reconnaissance module"

git push origin feature/new-module
```

Then open a Pull Request.

### Contribution ideas

You can contribute:

* New reconnaissance modules
* Python fallback implementations
* Tool integrations
* Bug fixes
* Performance improvements
* Unit tests
* Documentation
* Reporting improvements
* Detection fingerprints

---

# 📜 License

YuvaRecon is released under the **MIT License**.

See [`LICENSE`](LICENSE) for details.

---

# 👨‍💻 Project

**YuvaRecon**

Modular reconnaissance and attack-surface discovery framework for authorized security testing.

Built for:

```text
Security Researchers
Bug Bounty Hunters
Penetration Testers
Red Teamers
Security Engineers
Cybersecurity Students
```

---

<p align="center">

### ⭐ If YuvaRecon helps your security research, consider starring the repository.

**YuvaRecon — Discover. Enumerate. Analyze. Prioritize.**

</p>
