#!/usr/bin/env python3
"""bess-passport-lite — EU 2023/1542 Art. 77 Air-Gapped BESS SAT Meter Verifier & 70-Field DPP Gate.

Catch tampered BMS EEPROM / inflated SOH before SAT escrow release and the 2027-02-18
EU Battery Regulation (EU) 2023/1542 Art. 77 Digital Battery Passport cliff.

Zero external Python dependencies (100% Python 3.10+ standard library).
Fail-closed exit codes:
  0 = ESCROW_RELEASE_APPROVED (Meter vs BMS cross-check + EU DPP Day-1 gate passed)
  2 = ESCROW_HOLD_FAIL_CLOSED (BMS GIGO drift, cell/thermal/fault breach, or Day-1 DPP gap)
  3 = Corrupt/unparseable CSV or JSON input
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import hashlib
import json
from pathlib import Path
import re
import statistics
import sys
from typing import Any, Mapping, Sequence

__version__ = "0.1.0"
SCHEMA_VERSION = "bess.sat.passport.lite.v1"
EU_DPP_ENFORCEMENT_DATE = "2027-02-18"
ART48_DEFERRED_DATE = "2027-08-18"

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

OEM_CSV_TEMPLATES: dict[str, dict[str, str]] = {
    "sungrow_st2000": {
        "oem_name": "Sungrow PowerTitan / PowerStack (ST2000)",
        "timestamp_col": "timestamp_s",
        "power_kw_col": "rack_power_kw",
        "soc_col": "bms_soc_pct",
        "soh_col": "bms_soh_pct",
        "max_cell_v_col": "max_cell_v_mv",
        "min_cell_v_col": "min_cell_v_mv",
        "max_temp_col": "max_cell_temp_c",
        "fault_col": "fault_code",
    },
    "catl_enerone": {
        "oem_name": "CATL EnerOne / EnerC Plus",
        "timestamp_col": "ts_sec",
        "power_kw_col": "pcs_p_kw",
        "soc_col": "soc_percent",
        "soh_col": "soh_percent",
        "max_cell_v_col": "cell_v_max_mv",
        "min_cell_v_col": "cell_v_min_mv",
        "max_temp_col": "temp_max_c",
        "fault_col": "alarm_latched",
    },
    "byd_cube": {
        "oem_name": "BYD Cube Pro / MC Cube",
        "timestamp_col": "epoch_s",
        "power_kw_col": "dc_power_kw",
        "soc_col": "bms_soc",
        "soh_col": "bms_soh",
        "max_cell_v_col": "v_cell_hi_mv",
        "min_cell_v_col": "v_cell_lo_mv",
        "max_temp_col": "t_max_c",
        "fault_col": "fault_latch",
    },
    "sma_sunny_central": {
        "oem_name": "SMA Sunny Central Storage",
        "timestamp_col": "time_s",
        "power_kw_col": "ac_p_kw",
        "soc_col": "bat_soc_pct",
        "soh_col": "bat_soh_pct",
        "max_cell_v_col": "vmax_mv",
        "min_cell_v_col": "vmin_mv",
        "max_temp_col": "tmax_c",
        "fault_col": "latched_err",
    },
    "huawei_luna2000": {
        "oem_name": "Huawei LUNA2000-2.0MWh Smart String ESS",
        "timestamp_col": "sample_s",
        "power_kw_col": "active_power_kw",
        "soc_col": "soc",
        "soh_col": "soh",
        "max_cell_v_col": "cell_max_mv",
        "min_cell_v_col": "cell_min_mv",
        "max_temp_col": "cell_temp_max_c",
        "fault_col": "protection_fault",
    },
    "generic_csv": {
        "oem_name": "Generic BESS EMS/BMS CSV Export",
        "timestamp_col": "timestamp_s",
        "power_kw_col": "power_kw",
        "soc_col": "soc_pct",
        "soh_col": "soh_pct",
        "max_cell_v_col": "max_cell_v_mv",
        "min_cell_v_col": "min_cell_v_mv",
        "max_temp_col": "max_temp_c",
        "fault_col": "latched_fault",
    },
}

# Exact 70-field EU 2023/1542 Art. 77 & Annex XIII Digital Battery Passport Taxonomy
EU_DPP_70_FIELD_SPEC: tuple[tuple[str, str, str, str, bool, str], ...] = (
    # Cluster 1: General Battery & Manufacturer Identification (14)
    ("battery_udi", "general_identification", "Unique Battery Identifier (GS1/URI)", "public", True, "Annex XIII.1(a)"),
    ("manufacturer_name", "general_identification", "Manufacturer Legal Name", "public", True, "Annex XIII.1(b)"),
    ("manufacturer_eori_or_id", "general_identification", "Manufacturer Economic Operator ID / EORI", "public", True, "Annex XIII.1(b)"),
    ("manufacturer_contact_address", "general_identification", "Manufacturer Postal & Electronic Address", "public", True, "Annex XIII.1(b)"),
    ("manufacturing_facility_id", "general_identification", "Manufacturing Plant Identifier", "public", True, "Annex XIII.1(c)"),
    ("manufacturing_place_country", "general_identification", "Manufacturing Place (City & ISO Country)", "public", True, "Annex XIII.1(c)"),
    ("manufacturing_date_ym", "general_identification", "Manufacturing Date (YYYY-MM)", "public", True, "Annex XIII.1(d)"),
    ("putting_into_service_date", "general_identification", "Date of Putting Into Service (SAT)", "public", True, "Annex XIII.1(e)"),
    ("battery_category", "general_identification", "Battery Category (>2 kWh Industrial BESS)", "public", True, "Art. 3(13) / Annex XIII.1(f)"),
    ("battery_model_id", "general_identification", "Battery Model & Rack Variant", "public", True, "Annex XIII.1(g)"),
    ("battery_mass_kg", "general_identification", "Battery Total Mass (kg)", "public", True, "Annex XIII.1(h)"),
    ("battery_status", "general_identification", "Battery Status (Original / Repurposed / Reused)", "public", True, "Annex XIII.1(i)"),
    ("warranty_period_months", "general_identification", "Commercial Warranty Period (Months)", "public", True, "Annex XIII.1(j)"),
    ("economic_operator_eu_rep", "general_identification", "EU Economic Operator / Importer Responsible for DPP", "public", True, "Art. 77(4)"),
    # Cluster 2: Labels, Symbols, Conformity & Compliance (8)
    ("separate_collection_symbol", "labels_and_conformity", "Separate Collection Symbol (Crossed-Out Wheeled Bin)", "public", True, "Art. 13(4)"),
    ("heavy_metal_symbols", "labels_and_conformity", "Cadmium/Lead/Mercury Chemical Symbols (if applicable)", "public", True, "Art. 13(5)"),
    ("ce_marking_status", "labels_and_conformity", "CE Marking Conformity Affixation", "public", True, "Art. 19-20"),
    ("eu_declaration_of_conformity_id", "labels_and_conformity", "EU Declaration of Conformity Reference ID", "public", True, "Art. 18 / Annex IX"),
    ("eu_declaration_of_conformity_sha256", "labels_and_conformity", "EU Declaration of Conformity Document SHA-256", "public", True, "Annex XIII.1(k)"),
    ("notified_body_id", "labels_and_conformity", "Notified Body Identification Number (Carbon Footprint/DD)", "notified_body_and_authorities", True, "Art. 17"),
    ("conformity_test_reports_sha256", "labels_and_conformity", "Compliance Test Reports Bundle SHA-256 (IEC 62619/UL9540A)", "notified_body_and_authorities", True, "Annex XIII.3(a)"),
    ("extinguishing_agent_spec", "labels_and_conformity", "Usable Extinguishing Agent & Thermal Safety Protocol", "public", True, "Annex VI.A"),
    # Cluster 3: Carbon Footprint & Lifecycle (10)
    ("carbon_footprint_total_kgco2e_per_kwh", "carbon_footprint", "Total Lifecycle Carbon Footprint (kg CO2e / kWh)", "public", True, "Art. 7(1) / Annex II"),
    ("cf_raw_material_share_pct", "carbon_footprint", "Carbon Footprint Share: Raw Material Acquisition (%)", "public", True, "Annex II.4(a)"),
    ("cf_main_production_share_pct", "carbon_footprint", "Carbon Footprint Share: Main Product Production (%)", "public", True, "Annex II.4(b)"),
    ("cf_distribution_share_pct", "carbon_footprint", "Carbon Footprint Share: Distribution (%)", "public", True, "Annex II.4(c)"),
    ("cf_end_of_life_share_pct", "carbon_footprint", "Carbon Footprint Share: End of Life & Recycling (%)", "public", True, "Annex II.4(d)"),
    ("carbon_footprint_performance_class", "carbon_footprint", "Battery Carbon Footprint Performance Class", "public", True, "Art. 7(2)"),
    ("carbon_footprint_study_url_or_sha256", "carbon_footprint", "Public Carbon Footprint Study Web Link or Hash", "public", True, "Art. 7(1)(e)"),
    ("carbon_footprint_methodology_ver", "carbon_footprint", "Delegated Act Carbon Footprint Calculation Version", "public", True, "Annex II"),
    ("carbon_footprint_notified_body_verif", "carbon_footprint", "Notified Body Verification Reference for Carbon Footprint", "notified_body_and_authorities", True, "Annex VIII"),
    ("absolute_battery_carbon_footprint_kgco2e", "carbon_footprint", "Absolute Battery Carbon Footprint (kg CO2e total)", "public", True, "Annex XIII.1(l)"),
    # Cluster 4: Supply Chain Due Diligence (6 — Art. 48 deferred to 2027-08-18 via Reg 2025/1561)
    ("due_diligence_report_sha256", "supply_chain_due_diligence", "Art. 52 Supply Chain Due Diligence Report Hash", "public", False, "Art. 48-52 / Reg 2025/1561"),
    ("third_party_dd_verification_id", "supply_chain_due_diligence", "Notified Body Due Diligence Verification ID", "notified_body_and_authorities", False, "Art. 51 / Reg 2025/1561"),
    ("raw_material_origin_cobalt", "supply_chain_due_diligence", "Cobalt Supply Chain Origin Country Disclosure", "notified_body_and_authorities", False, "Annex X"),
    ("raw_material_origin_lithium", "supply_chain_due_diligence", "Lithium Supply Chain Origin Country Disclosure", "notified_body_and_authorities", False, "Annex X"),
    ("raw_material_origin_nickel", "supply_chain_due_diligence", "Nickel Supply Chain Origin Country Disclosure", "notified_body_and_authorities", False, "Annex X"),
    ("raw_material_origin_graphite", "supply_chain_due_diligence", "Natural Graphite Origin Country Disclosure", "notified_body_and_authorities", False, "Annex X"),
    # Cluster 5: Battery Materials, Composition & Recycled Content (12)
    ("battery_chemistry", "materials_and_composition", "Battery Chemistry (e.g., LFP / NMC811 / Na-ion)", "public", True, "Annex XIII.1(m)"),
    ("cathode_active_material", "materials_and_composition", "Cathode Active Material Composition", "legitimate_interest", True, "Annex XIII.2(a)"),
    ("anode_active_material", "materials_and_composition", "Anode Active Material Composition", "legitimate_interest", True, "Annex XIII.2(a)"),
    ("electrolyte_composition", "materials_and_composition", "Electrolyte Composition & Solvent Class", "legitimate_interest", True, "Annex XIII.2(a)"),
    ("hazardous_substances_list", "materials_and_composition", "Hazardous Substances Present (>0.1% w/w)", "public", True, "Annex XIII.1(n)"),
    ("critical_raw_materials_list", "materials_and_composition", "Critical Raw Materials Present (>0.1% w/w)", "public", True, "Annex XIII.1(o)"),
    ("recycled_cobalt_pct", "materials_and_composition", "Pre/Post-Consumer Recycled Cobalt Share (%)", "public", False, "Art. 8(1)"),
    ("recycled_lithium_pct", "materials_and_composition", "Pre/Post-Consumer Recycled Lithium Share (%)", "public", False, "Art. 8(1)"),
    ("recycled_nickel_pct", "materials_and_composition", "Pre/Post-Consumer Recycled Nickel Share (%)", "public", False, "Art. 8(1)"),
    ("recycled_lead_pct", "materials_and_composition", "Pre/Post-Consumer Recycled Lead Share (%)", "public", False, "Art. 8(1)"),
    ("renewable_content_share_pct", "materials_and_composition", "Renewable Material Content Share (%)", "public", False, "Annex XIII.1(p)"),
    ("substance_safety_data_sheet_sha256", "materials_and_composition", "REACH Safety Data Sheet (SDS) SHA-256", "legitimate_interest", True, "Annex XIII.2"),
    # Cluster 6: Circularity, Dismantling & Resource Efficiency (10)
    ("dismantling_manual_sha256", "circularity_and_dismantling", "Dismantling & Removal Manual SHA-256", "legitimate_interest", True, "Annex XIII.2(b)"),
    ("exploded_diagram_sha256", "circularity_and_dismantling", "Exploded Rack/Module Diagram SHA-256", "legitimate_interest", True, "Annex XIII.2(b)"),
    ("spare_parts_catalog_ref", "circularity_and_dismantling", "Spare Parts Postal/Web Ordering Source & Part Numbers", "legitimate_interest", True, "Annex XIII.2(c)"),
    ("safety_measures_handling_sha256", "circularity_and_dismantling", "High-Voltage Safety & Isolation Procedure SHA-256", "legitimate_interest", True, "Annex XIII.2(d)"),
    ("end_user_waste_prevention_info", "circularity_and_dismantling", "End-User Role in Waste Prevention & Separate Collection", "public", True, "Art. 74(1)"),
    ("repurposing_second_life_guidance", "circularity_and_dismantling", "Repurposing / Second-Life Technical Eligibility Info", "legitimate_interest", True, "Annex XIII.2(e)"),
    ("bms_reset_and_diagnostics_protocol", "circularity_and_dismantling", "Authorized BMS Diagnostics & Access Interface Spec", "legitimate_interest", True, "Art. 14"),
    ("collection_and_recycling_scheme_id", "circularity_and_dismantling", "EU EPR Producer Responsibility Organization (PRO) ID", "public", True, "Art. 56-57"),
    ("module_replaceability_rating", "circularity_and_dismantling", "Module Replaceability & Fastener Accessibility Spec", "legitimate_interest", True, "Annex XIII.2(b)"),
    ("packaging_recyclability_note", "circularity_and_dismantling", "Transport Packaging UN 3480 / Recyclability Spec", "public", False, "Annex XIII.1"),
    # Cluster 7: Performance, Durability & Verified SAT Telemetry (10)
    ("rated_capacity_kwh", "performance_and_durability", "Nameplate Rated Energy Capacity (kWh)", "public", True, "Annex IV.A / Annex XIII.1"),
    ("nominal_voltage_v", "performance_and_durability", "Nominal System DC Voltage (V)", "public", True, "Annex IV.A"),
    ("min_max_voltage_window_v", "performance_and_durability", "Operating Voltage Window Min-Max (V)", "public", True, "Annex IV.A"),
    ("original_power_capability_kw", "performance_and_durability", "Original Rated Power Capability (kW)", "public", True, "Annex IV.A"),
    ("expected_lifetime_cycles", "performance_and_durability", "Expected Lifetime Charge-Discharge Cycles (at Ref C-Rate)", "public", True, "Annex IV.A"),
    ("sat_verified_capacity_kwh", "performance_and_durability", "SAT Revenue-Meter Verified Usable Capacity (kWh)", "legitimate_interest", True, "Art. 14 / Annex VII"),
    ("sat_verified_soh_pct", "performance_and_durability", "SAT External-Meter Effective State of Health (%)", "legitimate_interest", True, "Art. 14 / Annex VII"),
    ("sat_verified_rte_pct", "performance_and_durability", "SAT Measured Round-Trip Energy Efficiency (%)", "public", True, "Annex IV.A / Annex VII"),
    ("sat_full_load_max_delta_v_mv", "performance_and_durability", "SAT Full-Load Max Cell Voltage Imbalance Delta-V (mV)", "legitimate_interest", True, "Art. 14 / Annex VII"),
    ("dynamic_in_use_cycle_count", "performance_and_durability", "Cumulative In-Use Full Equivalent Cycles (Dynamic)", "legitimate_interest", False, "Annex XIII.4"),
)
assert len(EU_DPP_70_FIELD_SPEC) == 70


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_file_sha256(path: Path | str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _to_decimal(val: Any, field_name: str) -> Decimal:
    if isinstance(val, bool) or val is None:
        raise ValueError(f"Invalid decimal for {field_name}: {val!r}")
    try:
        d = Decimal(str(val).strip())
    except (InvalidOperation, ValueError) as exc:
        raise ValueError(f"Invalid decimal for {field_name}: {val!r}") from exc
    if not d.is_finite():
        raise ValueError(f"Non-finite decimal for {field_name}: {val!r}")
    return d


def _q2(val: Decimal) -> str:
    return str(val.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))


def _is_valid_sha256(val: Any) -> bool:
    return isinstance(val, str) and bool(_HEX64_RE.match(val.strip()))


def _is_non_empty(val: Any) -> bool:
    if val is None:
        return False
    if isinstance(val, str):
        return bool(val.strip())
    if isinstance(val, (list, dict)):
        return len(val) > 0
    return True


def _parse_iso_date(val: Any) -> dt.date | None:
    if not isinstance(val, str):
        return None
    s = val.strip()[:10]
    if not _ISO_DATE_RE.match(s):
        return None
    try:
        return dt.date.fromisoformat(s)
    except ValueError:
        return None


def integrate_power_series(samples: Sequence[tuple[Decimal, Decimal]]) -> tuple[Decimal, Decimal, Decimal, Decimal]:
    """Exact Decimal trapezoidal integration of (timestamp_s, power_kw). +kW=discharge, -kW=charge."""
    if len(samples) < 2:
        raise ValueError("Time series must contain at least 2 samples")
    charge_kwh = Decimal("0")
    discharge_kwh = Decimal("0")
    peak_abs_kw = max(abs(p) for _, p in samples)
    max_dt = Decimal("0")
    sec_per_hour = Decimal("3600")
    two = Decimal("2")

    for idx in range(1, len(samples)):
        t0, p0 = samples[idx - 1]
        t1, p1 = samples[idx]
        dt_s = t1 - t0
        if dt_s <= 0:
            raise ValueError(f"Non-increasing timestamp at row {idx + 1}: {t0} -> {t1}")
        if dt_s > max_dt:
            max_dt = dt_s
        if p0 >= 0 and p1 >= 0:
            discharge_kwh += ((p0 + p1) / two) * (dt_s / sec_per_hour)
        elif p0 <= 0 and p1 <= 0:
            charge_kwh += (-(p0 + p1) / two) * (dt_s / sec_per_hour)
        else:
            abs_p0 = abs(p0)
            abs_p1 = abs(p1)
            dt_first = dt_s * (abs_p0 / (abs_p0 + abs_p1))
            dt_second = dt_s - dt_first
            if p0 > 0:
                discharge_kwh += (abs_p0 / two) * (dt_first / sec_per_hour)
                charge_kwh += (abs_p1 / two) * (dt_second / sec_per_hour)
            else:
                charge_kwh += (abs_p0 / two) * (dt_first / sec_per_hour)
                discharge_kwh += (abs_p1 / two) * (dt_second / sec_per_hour)

    return charge_kwh, discharge_kwh, peak_abs_kw, max_dt


def parse_external_meter_csv(
    csv_path: Path | str,
    *,
    timestamp_col: str = "timestamp_s",
    power_kw_col: str = "meter_power_kw",
) -> dict[str, Any]:
    path = Path(csv_path)
    file_sha256 = hash_file_sha256(path)
    samples: list[tuple[Decimal, Decimal]] = []
    with open(path, "r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames:
            raise ValueError("External meter CSV has no header row")
        fields = set(reader.fieldnames)
        if timestamp_col not in fields or power_kw_col not in fields:
            raise ValueError(f"External meter CSV missing columns ({timestamp_col}, {power_kw_col})")
        for row_idx, row in enumerate(reader, start=2):
            ts_val = _to_decimal(row.get(timestamp_col), f"meter.{timestamp_col}[row {row_idx}]")
            p_val = _to_decimal(row.get(power_kw_col), f"meter.{power_kw_col}[row {row_idx}]")
            samples.append((ts_val, p_val))
    charge_kwh, discharge_kwh, peak_kw, max_dt_s = integrate_power_series(samples)
    rte_pct = (discharge_kwh / charge_kwh) * Decimal("100") if charge_kwh > 0 else Decimal("0")
    return {
        "meter_series_sha256": file_sha256,
        "sample_count": len(samples),
        "start_ts_s": samples[0][0],
        "end_ts_s": samples[-1][0],
        "duration_s": samples[-1][0] - samples[0][0],
        "max_interval_s": max_dt_s,
        "charge_kwh": charge_kwh,
        "discharge_kwh": discharge_kwh,
        "peak_abs_power_kw": peak_kw,
        "rte_pct": rte_pct,
    }


def parse_bms_csv(
    csv_path: Path | str,
    *,
    oem_template: str = "sungrow_st2000",
    rated_power_kw: Decimal | None = None,
) -> dict[str, Any]:
    path = Path(csv_path)
    if oem_template not in OEM_CSV_TEMPLATES:
        raise ValueError(f"Unsupported oem_template {oem_template!r}")
    col_map = OEM_CSV_TEMPLATES[oem_template]
    required_cols = [
        col_map["timestamp_col"],
        col_map["power_kw_col"],
        col_map["soc_col"],
        col_map["soh_col"],
        col_map["max_cell_v_col"],
        col_map["min_cell_v_col"],
        col_map["max_temp_col"],
        col_map["fault_col"],
    ]
    file_sha256 = hash_file_sha256(path)
    samples: list[tuple[Decimal, Decimal]] = []
    soh_values: list[Decimal] = []
    delta_v_all: list[tuple[Decimal, Decimal]] = []
    peak_temp_c = Decimal("-273.15")
    latched_fault_rows = 0
    distinct_faults: set[str] = set()

    with open(path, "r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames:
            raise ValueError("EMS/BMS CSV has no header row")
        missing = [c for c in required_cols if c not in set(reader.fieldnames)]
        if missing:
            raise ValueError(f"EMS/BMS CSV missing columns for {oem_template}: {missing}")
        for row_idx, row in enumerate(reader, start=2):
            ts_val = _to_decimal(row.get(col_map["timestamp_col"]), f"bms.ts[row {row_idx}]")
            p_val = _to_decimal(row.get(col_map["power_kw_col"]), f"bms.power[row {row_idx}]")
            _ = _to_decimal(row.get(col_map["soc_col"]), f"bms.soc[row {row_idx}]")
            soh_val = _to_decimal(row.get(col_map["soh_col"]), f"bms.soh[row {row_idx}]")
            v_max = _to_decimal(row.get(col_map["max_cell_v_col"]), f"bms.vmax[row {row_idx}]")
            v_min = _to_decimal(row.get(col_map["min_cell_v_col"]), f"bms.vmin[row {row_idx}]")
            t_max = _to_decimal(row.get(col_map["max_temp_col"]), f"bms.temp[row {row_idx}]")
            if v_max < v_min:
                raise ValueError(f"Invalid cell voltage ordering at row {row_idx}")
            samples.append((ts_val, p_val))
            soh_values.append(soh_val)
            delta_v_all.append((abs(p_val), v_max - v_min))
            if t_max > peak_temp_c:
                peak_temp_c = t_max
            raw_fault = str(row.get(col_map["fault_col"]) or "").strip()
            if raw_fault and raw_fault.lower() not in {"0", "none", "ok", "false", "clear", "no_fault"}:
                latched_fault_rows += 1
                distinct_faults.add(raw_fault)

    charge_kwh, discharge_kwh, peak_kw, max_dt_s = integrate_power_series(samples)
    load_threshold = (
        (rated_power_kw * Decimal("0.40"))
        if (rated_power_kw is not None and rated_power_kw > 0)
        else (peak_kw * Decimal("0.50"))
    )
    high_load_deltas = [dv for p_abs, dv in delta_v_all if p_abs >= load_threshold]
    full_load_max_delta_v = max(high_load_deltas) if high_load_deltas else max(dv for _, dv in delta_v_all)
    median_soh = Decimal(str(statistics.median([float(x) for x in soh_values]))).quantize(
        Decimal("0.01"), rounding=ROUND_HALF_UP
    )
    return {
        "ems_bms_series_sha256": file_sha256,
        "oem_template": oem_template,
        "oem_name": col_map["oem_name"],
        "sample_count": len(samples),
        "start_ts_s": samples[0][0],
        "end_ts_s": samples[-1][0],
        "duration_s": samples[-1][0] - samples[0][0],
        "max_interval_s": max_dt_s,
        "charge_kwh": charge_kwh,
        "discharge_kwh": discharge_kwh,
        "bms_reported_soh_pct": median_soh,
        "full_load_max_delta_v_mv": int(full_load_max_delta_v.quantize(Decimal("1"), rounding=ROUND_HALF_UP)),
        "peak_temp_c": float(peak_temp_c.quantize(Decimal("0.1"), rounding=ROUND_HALF_UP)),
        "latched_fault_cnt": latched_fault_rows,
        "distinct_faults": sorted(distinct_faults),
    }


def build_eu_dpp_jsonld(
    dpp_fields_input: Mapping[str, Any],
    *,
    sat_telemetry: Mapping[str, Any] | None = None,
    site_id: str = "",
    rack_sn: str = "",
) -> dict[str, Any]:
    merged: dict[str, Any] = {str(k): v for k, v in dpp_fields_input.items()}
    if sat_telemetry:
        merged.setdefault("rated_capacity_kwh", sat_telemetry.get("nameplate_kwh"))
        merged["sat_verified_capacity_kwh"] = sat_telemetry.get("meter_measured_kwh")
        merged["sat_verified_soh_pct"] = sat_telemetry.get("effective_soh_meter_pct")
        merged["sat_verified_rte_pct"] = sat_telemetry.get("rte_pct")
        merged["sat_full_load_max_delta_v_mv"] = sat_telemetry.get("full_load_max_delta_v_mv")

    populated = 0
    day1_missing: list[dict[str, str]] = []
    deferred_missing: list[dict[str, str]] = []
    clusters: dict[str, dict[str, Any]] = {}
    access_tiers: dict[str, list[str]] = {
        "public": [],
        "legitimate_interest": [],
        "notified_body_and_authorities": [],
    }
    flat_fields: dict[str, Any] = {}

    for field_id, cluster, label, tier, day1_req, annex_ref in EU_DPP_70_FIELD_SPEC:
        val = merged.get(field_id)
        present = _is_non_empty(val)
        if present:
            populated += 1
        if day1_req and not present:
            day1_missing.append({"field_id": field_id, "cluster": cluster, "label": label, "annex_ref": annex_ref})
        elif not day1_req and not present:
            deferred_missing.append({"field_id": field_id, "cluster": cluster, "label": label, "annex_ref": annex_ref})
        access_tiers[tier].append(field_id)
        clusters.setdefault(cluster, {})[field_id] = {
            "label": label,
            "value": val if present else None,
            "accessTier": tier,
            "day1Mandatory": day1_req,
            "annexRef": annex_ref,
            "populated": present,
        }
        flat_fields[field_id] = val if present else None

    total = len(EU_DPP_70_FIELD_SPEC)
    completeness_pct = round((populated / total) * 100.0, 1)
    battery_udi = str(flat_fields.get("battery_udi") or "urn:eu-dpp:unassigned")
    jsonld_doc = {
        "@context": {
            "@vocab": "https://w3id.org/battery-pass/eu-2023-1542/v1#",
            "eu": "https://data.europa.eu/eli/reg/2023/1542/oj#",
            "dpp": "https://w3id.org/eu-dpp/core#",
        },
        "@id": f"urn:eu-battery-passport:{battery_udi}",
        "@type": ["eu:BatteryPassport", "dpp:IndustrialBatteryPassport"],
        "regulation": "Regulation (EU) 2023/1542 Art. 77 & Annex XIII",
        "enforcementDate": EU_DPP_ENFORCEMENT_DATE,
        "art48DueDiligenceDeferredUntil": ART48_DEFERRED_DATE,
        "siteId": site_id,
        "rackSerial": rack_sn,
        "fieldCount": total,
        "populatedFieldCount": populated,
        "completenessPct": completeness_pct,
        "day1MissingCount": len(day1_missing),
        "accessTierMap": access_tiers,
        "clusters": clusters,
        "fields": flat_fields,
        "satPhysicalCrossVerification": dict(sat_telemetry) if sat_telemetry else None,
    }
    return {
        "jsonld": jsonld_doc,
        "dpp_jsonld_sha256": sha256_hex(canonical_json(jsonld_doc)),
        "total_fields": total,
        "populated_fields": populated,
        "completeness_pct": completeness_pct,
        "day1_blockers_cnt": len(day1_missing),
        "day1_missing_fields": day1_missing,
        "deferred_missing_cnt": len(deferred_missing),
    }


def audit_bess_sat(
    package: Mapping[str, Any],
    *,
    meter_csv_path: Path | str,
    bms_csv_path: Path | str,
) -> dict[str, Any]:
    """Run deterministic offline SAT meter-vs-BMS cross-verification and 70-field EU DPP gate."""
    site_id = str(package.get("site_id", "UNKNOWN-SITE")).strip()
    rack_sn = str(package.get("rack_sn", "UNKNOWN-RACK")).strip()
    oem_template = str(package.get("oem_template", "sungrow_st2000")).strip()
    sat_date_str = str(package.get("sat_date_utc", "2026-12-06")).strip()
    nameplate_kwh = _to_decimal(package.get("nameplate_kwh"), "nameplate_kwh")
    rated_power_kw = (
        _to_decimal(package.get("rated_power_kw"), "rated_power_kw")
        if package.get("rated_power_kw") is not None
        else nameplate_kwh * Decimal("0.5")
    )

    thresholds = dict(package.get("thresholds") or {})
    max_drift_pct = _to_decimal(thresholds.get("max_drift_pct", "2.00"), "max_drift_pct")
    max_soh_gap_pct = _to_decimal(thresholds.get("max_soh_gap_pct", "2.00"), "max_soh_gap_pct")
    min_soh_pct = _to_decimal(thresholds.get("min_contract_soh_pct", "95.00"), "min_contract_soh_pct")
    min_rte_pct = _to_decimal(thresholds.get("min_rte_pct", "85.00"), "min_rte_pct")
    max_delta_v_mv = int(thresholds.get("max_delta_v_mv", 50))
    max_temp_c = float(thresholds.get("max_temp_c", 45.0))
    max_ts_skew_s = _to_decimal(thresholds.get("max_ts_skew_s", "60"), "max_ts_skew_s")

    meter_info = dict(package.get("external_meter") or {})
    meter_cal_sha = str(meter_info.get("calibration_cert_sha256", "")).strip().lower()
    meter_cal_valid_until = str(meter_info.get("calibration_valid_until", "")).strip()

    meter_res = parse_external_meter_csv(
        meter_csv_path,
        timestamp_col=str(meter_info.get("timestamp_col", "timestamp_s")),
        power_kw_col=str(meter_info.get("power_kw_col", "meter_power_kw")),
    )
    bms_res = parse_bms_csv(
        bms_csv_path,
        oem_template=oem_template,
        rated_power_kw=rated_power_kw,
    )

    blockers: list[str] = []
    if not _is_valid_sha256(meter_cal_sha):
        blockers.append("EXTERNAL_METER_CALIBRATION_CERT_SHA256_MISSING_OR_INVALID")
    sat_d = _parse_iso_date(sat_date_str)
    cal_d = _parse_iso_date(meter_cal_valid_until)
    if sat_d is None or cal_d is None or cal_d < sat_d:
        blockers.append("EXTERNAL_METER_CALIBRATION_EXPIRED_OR_INVALID")

    if abs(meter_res["start_ts_s"] - bms_res["start_ts_s"]) > max_ts_skew_s or abs(meter_res["end_ts_s"] - bms_res["end_ts_s"]) > max_ts_skew_s:
        blockers.append("SERIES_TIMESTAMP_MISALIGNMENT")

    meter_charge_kwh = meter_res["charge_kwh"]
    meter_measured_kwh = meter_res["discharge_kwh"]
    bms_reported_kwh = bms_res["discharge_kwh"]
    if meter_charge_kwh <= 0 or meter_measured_kwh <= 0:
        blockers.append("INCOMPLETE_FULL_CYCLE_SAT_LOG")

    meter_vs_bms_drift_pct = (
        ((bms_reported_kwh - meter_measured_kwh) / meter_measured_kwh) * Decimal("100")
        if meter_measured_kwh > 0
        else Decimal("100.00")
    )
    effective_soh_meter_pct = (meter_measured_kwh / nameplate_kwh) * Decimal("100")
    capacity_fade_delta_pct = Decimal("100.00") - effective_soh_meter_pct
    bms_reported_soh_pct = bms_res["bms_reported_soh_pct"]
    soh_reporting_gap_pct = bms_reported_soh_pct - effective_soh_meter_pct
    rte_pct = meter_res["rte_pct"]

    bms_tamper_suspected = False
    if abs(meter_vs_bms_drift_pct) > max_drift_pct:
        bms_tamper_suspected = True
        blockers.append(f"BMS_VS_METER_CAPACITY_DRIFT_EXCEEDED(drift={_q2(meter_vs_bms_drift_pct)}%)")
    if soh_reporting_gap_pct > max_soh_gap_pct:
        bms_tamper_suspected = True
        blockers.append(f"BMS_SOH_OVERREPORT_GAP_EXCEEDED(gap=+{_q2(soh_reporting_gap_pct)}%)")
    if effective_soh_meter_pct < min_soh_pct:
        blockers.append(f"EFFECTIVE_METER_SOH_BELOW_CONTRACT_FLOOR({_q2(effective_soh_meter_pct)}%)")
    if rte_pct < min_rte_pct:
        blockers.append(f"ROUND_TRIP_EFFICIENCY_BELOW_FLOOR({_q2(rte_pct)}%)")
    if bms_res["full_load_max_delta_v_mv"] > max_delta_v_mv:
        blockers.append(f"FULL_LOAD_CELL_DELTA_V_EXCEEDED({bms_res['full_load_max_delta_v_mv']}mV)")
    if bms_res["peak_temp_c"] > max_temp_c:
        blockers.append(f"PEAK_CELL_TEMPERATURE_EXCEEDED({bms_res['peak_temp_c']}C)")
    if bms_res["latched_fault_cnt"] > 0:
        blockers.append(f"LATCHED_BMS_FAULTS_PRESENT(count={bms_res['latched_fault_cnt']})")

    sat_telemetry = {
        "nameplate_kwh": _q2(nameplate_kwh),
        "meter_charge_kwh": _q2(meter_charge_kwh),
        "meter_measured_kwh": _q2(meter_measured_kwh),
        "bms_reported_kwh": _q2(bms_reported_kwh),
        "meter_vs_bms_drift_pct": _q2(meter_vs_bms_drift_pct),
        "effective_soh_meter_pct": _q2(effective_soh_meter_pct),
        "capacity_fade_delta_pct": _q2(capacity_fade_delta_pct),
        "bms_reported_soh_pct": _q2(bms_reported_soh_pct),
        "soh_reporting_gap_pct": _q2(soh_reporting_gap_pct),
        "rte_pct": _q2(rte_pct),
        "full_load_max_delta_v_mv": bms_res["full_load_max_delta_v_mv"],
        "peak_temp_c": bms_res["peak_temp_c"],
        "latched_fault_cnt": bms_res["latched_fault_cnt"],
    }
    dpp_res = build_eu_dpp_jsonld(
        dict(package.get("dpp_fields") or {}),
        sat_telemetry=sat_telemetry,
        site_id=site_id,
        rack_sn=rack_sn,
    )
    if dpp_res["day1_blockers_cnt"] > 0:
        blockers.append(f"EU_DPP_DAY1_MANDATORY_FIELDS_MISSING(count={dpp_res['day1_blockers_cnt']})")

    passed = len(blockers) == 0
    return {
        "schema_version": SCHEMA_VERSION,
        "site_id": site_id,
        "rack_sn": rack_sn,
        "oem_template": oem_template,
        "oem_name": bms_res["oem_name"],
        "meter_series_sha256": meter_res["meter_series_sha256"],
        "ems_bms_series_sha256": bms_res["ems_bms_series_sha256"],
        **sat_telemetry,
        "bms_tamper_suspected": bms_tamper_suspected,
        "eu_dpp_70field_total": dpp_res["total_fields"],
        "eu_dpp_70field_populated": dpp_res["populated_fields"],
        "eu_dpp_70field_completeness_pct": dpp_res["completeness_pct"],
        "eu_dpp_day1_blockers_cnt": dpp_res["day1_blockers_cnt"],
        "eu_dpp_day1_missing_fields": dpp_res["day1_missing_fields"],
        "dpp_jsonld_sha256": dpp_res["dpp_jsonld_sha256"],
        "dpp_jsonld": dpp_res["jsonld"],
        "blockers": blockers,
        "sat_pass_flag": passed,
        "escrow_verdict": "ESCROW_RELEASE_APPROVED" if passed else "ESCROW_HOLD_FAIL_CLOSED",
        "exit_code": 0 if passed else 2,
    }


def format_markdown(report: Mapping[str, Any]) -> str:
    lines = [
        f"# bess-passport-lite SAT Escrow & EU 2023/1542 DPP Report — `{report['site_id']}`",
        "",
        f"- **Escrow Verdict**: `{report['escrow_verdict']}` (exit code `{report['exit_code']}`)",
        f"- **OEM Template**: `{report['oem_template']}` ({report['oem_name']})",
        f"- **External Meter vs BMS**: `{report['meter_measured_kwh']} kWh` vs `{report['bms_reported_kwh']} kWh` (drift `{report['meter_vs_bms_drift_pct']}%`, tamper flag: `{report['bms_tamper_suspected']}`)",
        f"- **Effective Meter SOH / Fade**: `{report['effective_soh_meter_pct']}%` (`-{report['capacity_fade_delta_pct']}%` fade; BMS SOH `{report['bms_reported_soh_pct']}%`, gap `{report['soh_reporting_gap_pct']}%`)",
        f"- **Round-Trip Efficiency (RTE)**: `{report['rte_pct']}%`",
        f"- **Cell Delta-V / Peak Temp / Faults**: `{report['full_load_max_delta_v_mv']} mV` / `{report['peak_temp_c']} C` / `{report['latched_fault_cnt']}` latched",
        f"- **EU 2023/1542 70-Field DPP**: `{report['eu_dpp_70field_populated']}/70` (`{report['eu_dpp_70field_completeness_pct']}%`) · Day-1 blockers: `{report['eu_dpp_day1_blockers_cnt']}`",
        f"- **JSON-LD SHA-256**: `{report['dpp_jsonld_sha256']}`",
    ]
    if report["blockers"]:
        lines.extend(["", "## Fail-Closed Blockers"])
        for b in report["blockers"]:
            lines.append(f"- `{b}`")
    return "\n".join(lines)


def _cli(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="bess-passport-lite",
        description="EU 2023/1542 Art. 77 Air-Gapped BESS SAT External-Meter Verifier & 70-Field DPP Gate",
    )
    parser.add_argument("--package", required=True, help="Path to BESS SAT + 70-field DPP manifest JSON")
    parser.add_argument("--meter-csv", required=True, help="Path to calibrated external revenue-grade meter CSV")
    parser.add_argument("--bms-csv", required=True, help="Path to OEM EMS/BMS SAT CSV export")
    parser.add_argument("--export-jsonld", default="", help="Optional path to write the 70-field EU DPP JSON-LD")
    parser.add_argument("--format", choices=("md", "json"), default="md")
    args = parser.parse_args(argv)

    try:
        with open(args.package, "r", encoding="utf-8") as fh:
            pkg = json.load(fh)
        report = audit_bess_sat(pkg, meter_csv_path=args.meter_csv, bms_csv_path=args.bms_csv)
    except Exception as exc:
        print(f"ERROR (corrupt input): {exc}", file=sys.stderr)
        return 3

    if args.export_jsonld:
        out_p = Path(args.export_jsonld)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(report["dpp_jsonld"], indent=2, sort_keys=True), encoding="utf-8")

    if args.format == "json":
        slim = {k: v for k, v in report.items() if k != "dpp_jsonld"}
        print(json.dumps(slim, indent=2, sort_keys=True))
    else:
        print(format_markdown(report))

    return int(report["exit_code"])


if __name__ == "__main__":
    raise SystemExit(_cli())
