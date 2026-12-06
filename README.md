# `bess-passport-lite` — EU 2023/1542 Art. 77 BESS SAT External-Meter Verifier & 70-Field DPP Gate

[![CI](https://github.com/pjrpjr/bess-passport-lite/actions/workflows/ci.yml/badge.svg)](https://github.com/pjrpjr/bess-passport-lite/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B%20stdlib%20only-brightgreen.svg)](#3-second-quickstart)
[![Live Browser Demo](https://img.shields.io/badge/Demo-Interactive%20BESS%20SAT%20Auditor-38bdf8.svg)](https://pjrpjr.github.io/bess-passport-lite/)

> **Catch tampered BMS EEPROM / inflated SOH before SAT escrow release — and export a validated 70-field EU 2023/1542 Art. 77 JSON-LD Digital Battery Passport completely offline.**
> Single-file Python 3 stdlib CLI · Zero `pip` dependencies · Fail-closed exit code `2` · 100% client-side dark-mode browser auditor (`docs/index.html`).

> **Live Interactive Browser Demo**: https://pjrpjr.github.io/bess-passport-lite/

---

## Why 2027-02-18 Is a Hard Physical & Escrow Cliff for >2 kWh Industrial BESS

On **18 February 2027**, **Regulation (EU) 2023/1542 Article 77 & Article 14** enforces the mandatory **Digital Battery Passport (DPP)** across all industrial and grid-scale batteries `>2 kWh` placed on the EU market or put into service (zero Omnibus deferral; only Art. 48 supply-chain due diligence was deferred to `2027-08-18` via Regulation (EU) 2025/1561, and the official EU DPP registry went live on `2026-07-20`).

Two real-world failure modes break naive commissioning workflows:

1. **Air-Gapped OT Sites Cannot Run Cloud BMS Probes**: Grid and C&I industrial BESS enclosures are strictly air-gapped from third-party cloud telemetry agents.
2. **Static BMS Snapshots Are Vulnerable to EEPROM / Firmware GIGO**: Trusting a static BMS register snapshot lets inflated SOH or smoothed coulomb counts slip past Site Acceptance Testing (SAT) and unlock 20%–30% EPC milestone escrow payments on degraded cells.

`bess-passport-lite` cross-verifies OEM EMS/BMS CSV logs (**Sungrow / CATL / BYD / SMA / Huawei / Generic**) against an **independent calibrated external revenue-grade AC/DC power meter** full charge/discharge CSV using exact `Decimal` trapezoidal integration, computes **Round-Trip Efficiency (RTE)**, **effective meter SOH**, **capacity fade delta**, and **meter-vs-BMS drift**, and builds a validated **70-field W3C JSON-LD Digital Battery Passport** ready for import into an accredited Art. 77(3) online QR registry.

---

## 3-Second Quickstart

No `pip install` required (or install via `uvx` / `pip`). Runs 100% air-gapped on Python 3.10+ — or open [`docs/index.html`](./docs/index.html) / [pjrpjr.github.io/bess-passport-lite](https://pjrpjr.github.io/bess-passport-lite/).

```bash
# Run directly with zero dependencies:
python3 bess_passport_lite.py \
  --package examples/bess_sat_pass_sungrow.json \
  --meter-csv examples/external_meter_pass.csv \
  --bms-csv examples/bms_sungrow_pass.csv \
  --export-jsonld /tmp/eu_dpp_70field.jsonld
```

Or run via `uvx`:

```bash
uvx --from git+https://github.com/pjrpjr/bess-passport-lite bess-passport-lite \
  --package examples/bess_sat_pass_sungrow.json \
  --meter-csv examples/external_meter_pass.csv \
  --bms-csv examples/bms_sungrow_pass.csv
```

### Catch Tampered BMS EEPROM Inflation (Fail-Closed Exit Code `2`)

```bash
python3 bess_passport_lite.py \
  --package examples/bess_sat_pass_sungrow.json \
  --meter-csv examples/external_meter_fraud.csv \
  --bms-csv examples/bms_sungrow_fraud_eeprom.csv \
  --format json
```

---

## Fail-Closed Escrow Gate & Exit Codes

| Gate | Deterministic Check | Failure Exit Code |
|---|---|---:|
| **External Meter Calibration Lock** | Valid 64-hex calibration cert SHA-256 + unexpired calibration date vs SAT date | `2` |
| **Timestamp Synchronization** | External meter & OEM BMS CSV start/end timestamps aligned within tolerance (`<= 60s`) | `2` |
| **BMS vs Revenue Meter Anti-GIGO** | Exact `Decimal` trapezoidal integration: `abs((bms_kwh - meter_kwh) / meter_kwh) <= 2.0%` and `bms_soh - meter_soh <= 2.0%` | `2` |
| **Contract SOH & RTE Floors** | `effective_soh_meter_pct >= 95.0%` and `rte_pct >= 85.0%` (configurable per contract / second-life) | `2` |
| **Cell Consistency, Thermal & Faults** | Full-load cell `Delta-V <= 50 mV`, `peak_temp_c <= 45.0 C`, `latched_fault_cnt == 0` | `2` |
| **EU 2023/1542 70-Field JSON-LD DPP** | Exact 70-field taxonomy across 7 Annex XIII clusters & 3 access tiers; zero Day-1 blockers (Art. 48 deferred to `2027-08-18` non-blocking) | `2` |
| **Corrupt Input** | Malformed JSON manifest or broken CSV header/timestamps | `3` |

---

## Run Standalone Tests

```bash
python3 -W error::ResourceWarning -m unittest test_standalone.py -v
```

---

## Enterprise Dual-Key Ed25519 + RFC 3161 TSA Full Edition

`bess-passport-lite` runs deterministic air-gapped SAT verification and 70-field JSON-LD assembly locally. When releasing **20%–30% EPC SAT escrow tranches**, underwriting **BESS performance warranty insurance**, or closing **second-life M&A**, single-party local reports cannot defeat backdating or vendor self-attestation disputes.

**BESS-Passport-Seal Full Edition** adds:
- **Bilateral Dual-Key Ed25519 Co-Signing** (Independent Engineer + EPC Contractor — mathematically rejects same-key self-cosigning).
- **Native OpenSSL RFC 3161 TSA Anchoring** bound to the SAT evidence Merkle root & 70-field JSON-LD SHA-256.
- **Tamper-Evident Hash-Chained Fleet Ledger** + 1-page offline-verifiable HTML/MD lender & insurer dossiers.

👉 **[Request an Enterprise IE White-Label Seat or Air-Gapped SAT Pilot](https://github.com/pjrpjr/bess-passport-lite/issues/new?template=b2b_enterprise_inquiry.yml)**
