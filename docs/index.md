<div align="center">
 <p>
    <img alt="Washizukami Logo" src="assets/Logo.png" width="60%">
 </p>
</div>

# Washizukami (鷲掴)

> **Windows Forensic Evidence Collection Tool**

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](https://github.com/tadmaddad/Washizukami-Collector/blob/main/LICENSE)
[![Built with Rust](https://img.shields.io/badge/Built%20with-Rust-orange.svg)](https://www.rust-lang.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-blue.svg)]()

---

## Overview

**Washizukami (鷲掴)** is a fast forensic evidence collection tool for Windows, implemented in Rust.

Even when the OS has files locked, it can acquire artifacts such as registry hives and event logs by directly parsing the NTFS Master File Table (MFT). Collected evidence is saved alongside an audit log containing SHA-256 hashes, making it ready to feed directly into various analysis tools.

This tool was inspired by [CDIR-C](https://github.com/CyberDefenseInstitute/CDIR) (Cyber Defense Institute). It aims to deliver the live-system artifact collection approach pioneered by CDIR-C as a portable single binary through a Rust implementation.

**Example analysis tools it pairs with:**

- [Hayabusa](https://github.com/Yamato-Security/hayabusa) — Threat hunting for Windows event logs
- [Velociraptor](https://github.com/Velocidex/velociraptor) / [KAPE](https://www.kroll.com/en/services/cyber-risk/incident-response-litigation-support/kroll-artifact-parser-extractor-kape) and other forensic frameworks
- Ingestion into SIEMs such as ELK Stack / Splunk

### Project Philosophy

> **Keep it simple. Keep it reliable.**

Washizukami is not aiming to become a general-purpose DFIR platform. It does one job — collecting evidence during the first hours of a Windows incident — and leaves analysis to the tools built for it. New default behaviour is added sparingly, and the command line stays small enough to use correctly under pressure.

What that restraint buys is the other half: collection that is dependable, reproducible, and maintainable. Every default artifact is one we intend to keep verifying, which is why the definition set is deliberately smaller than it could be.

---

## Features

| Feature                            | Description                                                                                               |
| ---------------------------------- | --------------------------------------------------------------------------------------------------------- |
| **NTFS Raw Read**                  | Directly parses the MFT to bypass OS file locks during collection                                         |
| **SHA-256 Integrity Verification** | Hashes all collected files to enable tamper detection                                                     |
| **Audit Log**                      | Structured log (`collection.log`) containing timestamps, collection method, and SHA-256 hashes            |
| **Single Binary**                  | Artifact definitions are embedded at compile time — no external files needed at runtime                   |
| **Flexible Filtering**             | Filter by category via `--category` (include or exclude with `!` prefix), or fine-tune via `config.yaml`  |
| **ZIP Output**                     | Compresses all collected artifacts into a single ZIP after collection for easy exfiltration               |
| **Memory Acquisition Integration** | `--mem` option integrates with [WinPmem](https://github.com/Velocidex/WinPmem) to capture memory dumps    |
| **Dry-Run Mode**                   | Verify collection target paths without touching the filesystem                                            |
| **YARA Scanning**                  | `scan` subcommand scans persistence mechanisms with YARA-X, collecting detected files into `infected.zip` |
| **Confirmation Prompt**            | Prompts `[y/N]` before starting collection or scanning to prevent accidental execution                    |


---

## Origin of the Name: Why "Washizukami (鷲掴)"?

This tool is named out of deep respect for **[Hayabusa](https://github.com/Yamato-Security/hayabusa)**, the de facto standard for Windows log analysis and a favorite among security engineers.

If the Hayabusa (Peregrine Falcon) — the king of the skies — spots its prey with razor-sharp eyes, then this tool physically "eagle-grabs" (鷲掴み) that prey (artifacts), overpowering even OS restrictions (file locks) to bring them back. The name embodies that commitment to powerful evidence collection.

...That said, the above is the official (serious) explanation.

We occasionally receive insinuations that "the author's personal preferences may be reflected in the naming," but this is categorically untrue. All we want is to hold NTFS MFT entries and registry hives — firmly, yet gently — through legally proper procedures.
