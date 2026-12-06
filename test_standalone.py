"""Standalone adversarial unit tests for bess-passport-lite (zero sovereign_core imports)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import bess_passport_lite as bp


class BessPassportLiteTests(unittest.TestCase):
    def test_zero_sovereign_core_imports_and_zero_cdn_docs(self) -> None:
        src = (HERE / "bess_passport_lite.py").read_text(encoding="utf-8")
        self.assertNotIn("import sovereign_core", src)
        self.assertNotIn("from sovereign_core", src)
        html_doc = (HERE / "docs" / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("cdn.jsdelivr", html_doc)
        self.assertNotIn("unpkg.com", html_doc)
        self.assertNotIn("fonts.googleapis", html_doc)
        self.assertEqual(len(bp.EU_DPP_70_FIELD_SPEC), 70)

    def test_examples_pass_and_bms_eeprom_fraud_fail_closed(self) -> None:
        with open(HERE / "examples" / "bess_sat_pass_sungrow.json", "r", encoding="utf-8") as fh:
            pkg = json.load(fh)

        rep_ok = bp.audit_bess_sat(
            pkg,
            meter_csv_path=HERE / "examples" / "external_meter_pass.csv",
            bms_csv_path=HERE / "examples" / "bms_sungrow_pass.csv",
        )
        self.assertTrue(rep_ok["sat_pass_flag"], rep_ok["blockers"])
        self.assertEqual(rep_ok["exit_code"], 0)
        self.assertEqual(rep_ok["escrow_verdict"], "ESCROW_RELEASE_APPROVED")
        self.assertEqual(rep_ok["eu_dpp_70field_total"], 70)
        self.assertEqual(rep_ok["eu_dpp_day1_blockers_cnt"], 0)
        self.assertFalse(rep_ok["bms_tamper_suspected"])

        rep_fraud = bp.audit_bess_sat(
            pkg,
            meter_csv_path=HERE / "examples" / "external_meter_fraud.csv",
            bms_csv_path=HERE / "examples" / "bms_sungrow_fraud_eeprom.csv",
        )
        self.assertFalse(rep_fraud["sat_pass_flag"])
        self.assertEqual(rep_fraud["exit_code"], 2)
        self.assertEqual(rep_fraud["escrow_verdict"], "ESCROW_HOLD_FAIL_CLOSED")
        self.assertTrue(rep_fraud["bms_tamper_suspected"])
        joined = " | ".join(rep_fraud["blockers"])
        self.assertIn("BMS_VS_METER_CAPACITY_DRIFT_EXCEEDED", joined)
        self.assertIn("BMS_SOH_OVERREPORT_GAP_EXCEEDED", joined)

    def test_missing_day1_dpp_fields_fail_closed(self) -> None:
        with open(HERE / "examples" / "bess_sat_fail_missing_dpp.json", "r", encoding="utf-8") as fh:
            pkg_bad_dpp = json.load(fh)
        rep = bp.audit_bess_sat(
            pkg_bad_dpp,
            meter_csv_path=HERE / "examples" / "external_meter_pass.csv",
            bms_csv_path=HERE / "examples" / "bms_sungrow_pass.csv",
        )
        self.assertFalse(rep["sat_pass_flag"])
        self.assertGreaterEqual(rep["eu_dpp_day1_blockers_cnt"], 2)
        self.assertEqual(rep["exit_code"], 2)

    def test_cli_exit_codes_and_jsonld_export(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            jsonld_out = Path(td) / "out.jsonld"
            p_ok = subprocess.run(
                [
                    sys.executable,
                    str(HERE / "bess_passport_lite.py"),
                    "--package",
                    str(HERE / "examples" / "bess_sat_pass_sungrow.json"),
                    "--meter-csv",
                    str(HERE / "examples" / "external_meter_pass.csv"),
                    "--bms-csv",
                    str(HERE / "examples" / "bms_sungrow_pass.csv"),
                    "--export-jsonld",
                    str(jsonld_out),
                    "--format",
                    "json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
            self.assertTrue(jsonld_out.is_file())
            doc = json.loads(jsonld_out.read_text(encoding="utf-8"))
            self.assertEqual(doc["fieldCount"], 70)
            self.assertIn("eu:BatteryPassport", doc["@type"])

            p_fail = subprocess.run(
                [
                    sys.executable,
                    str(HERE / "bess_passport_lite.py"),
                    "--package",
                    str(HERE / "examples" / "bess_sat_pass_sungrow.json"),
                    "--meter-csv",
                    str(HERE / "examples" / "external_meter_fraud.csv"),
                    "--bms-csv",
                    str(HERE / "examples" / "bms_sungrow_fraud_eeprom.csv"),
                    "--format",
                    "json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_fail.returncode, 2)


if __name__ == "__main__":
    unittest.main()
