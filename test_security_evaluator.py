"""Unit tests for the security report evaluator."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from security_evaluator import (
    AUDIT_DIR_ENV,
    evaluate_security,
    recover_pending_evaluations,
)


def finding(
    rule_id: str,
    fingerprint: str,
    severity: str,
    evidence_ref: str,
    **extra: object,
) -> dict:
    return {
        "rule_id": rule_id,
        "fingerprint": fingerprint,
        "severity": severity,
        "evidence_ref": evidence_ref,
        **extra,
    }


def report(
    source: str,
    status: str = "SUCCESS",
    findings: list[dict] | None = None,
    build_id: str = "build-42",
) -> dict:
    result = {
        "source": source,
        "build_id": build_id,
        "status": status,
    }
    if status == "SUCCESS":
        result["findings"] = findings or []
    return result


def payload(*reports: dict, build_id: str = "build-42") -> dict:
    return {"build_id": build_id, "scan_reports": list(reports)}


def sample_payload() -> dict:
    return payload(
        report(
            "SOURCE",
            findings=[
                finding(
                    "HARDCODED_SECRET",
                    "secret-1",
                    "HIGH",
                    "src/config.py:12",
                    raw_excerpt="<sensitive source excerpt>",
                )
            ],
        ),
        report(
            "BINARY",
            findings=[
                finding(
                    "UNSAFE_FUNCTION",
                    "binary-1",
                    "MEDIUM",
                    "bin/app:0x120",
                )
            ],
        ),
        report(
            "IMAGE",
            findings=[
                finding(
                    "HARDCODED_SECRET",
                    "secret-1",
                    "MEDIUM",
                    "image:layer-3",
                )
            ],
        ),
        report(
            "LOG",
            findings=[
                finding(
                    "SECRET_IN_LOG",
                    "log-secret-1",
                    "LOW",
                    "event:8cf2",
                    raw_excerpt="<sensitive log excerpt>",
                )
            ],
        ),
    )


class SecurityEvaluatorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.audit_directory = Path(self.temporary_directory.name)
        self.environment_patch = patch.dict(
            os.environ,
            {AUDIT_DIR_ENV: str(self.audit_directory)},
        )
        self.environment_patch.start()
        self.addCleanup(self.environment_patch.stop)

    def test_sample_aggregation_is_explainable_and_deterministic(self) -> None:
        result = evaluate_security(sample_payload())

        self.assertEqual(result["decision"], "BLOCK")
        self.assertEqual(
            result["scans"],
            [
                {"source": "SOURCE", "status": "SUCCESS"},
                {"source": "BINARY", "status": "SUCCESS"},
                {"source": "IMAGE", "status": "SUCCESS"},
                {"source": "LOG", "status": "SUCCESS"},
            ],
        )
        self.assertEqual(
            result["risks"],
            [
                {
                    "rule_id": "HARDCODED_SECRET",
                    "fingerprint": "secret-1",
                    "severity": "HIGH",
                    "sources": ["SOURCE", "IMAGE"],
                    "evidence_refs": ["image:layer-3", "src/config.py:12"],
                    "action": "BLOCK",
                },
                {
                    "rule_id": "SECRET_IN_LOG",
                    "fingerprint": "log-secret-1",
                    "severity": "LOW",
                    "sources": ["LOG"],
                    "evidence_refs": ["event:8cf2"],
                    "action": "BLOCK",
                },
                {
                    "rule_id": "UNSAFE_FUNCTION",
                    "fingerprint": "binary-1",
                    "severity": "MEDIUM",
                    "sources": ["BINARY"],
                    "evidence_refs": ["bin/app:0x120"],
                    "action": "REVIEW",
                },
            ],
        )
        self.assertEqual(
            result["reasons"],
            [
                {
                    "code": "HIGH_SEVERITY",
                    "rule_id": "HARDCODED_SECRET",
                    "fingerprint": "secret-1",
                },
                {
                    "code": "SECRET_IN_LOG",
                    "rule_id": "SECRET_IN_LOG",
                    "fingerprint": "log-secret-1",
                },
                {
                    "code": "REVIEW_REQUIRED",
                    "rule_id": "UNSAFE_FUNCTION",
                    "fingerprint": "binary-1",
                },
            ],
        )

    def test_old_build_reports_are_ignored_before_field_validation(self) -> None:
        old_report = {
            "source": "SOURCE",
            "build_id": "build-41",
            "status": "SUCCESS",
            "findings": "malformed but irrelevant for an old build",
        }

        result = evaluate_security(payload(old_report))

        self.assertEqual(result["decision"], "WAIT")
        self.assertEqual(result["risks"], [])
        self.assertTrue(
            all(scan["status"] == "MISSING" for scan in result["scans"])
        )

    def test_missing_failed_and_conflict_scans_are_reported(self) -> None:
        result = evaluate_security(
            payload(
                report("BINARY", status="FAILED"),
                report("IMAGE"),
                report("IMAGE"),
                # LOG is intentionally absent.
            )
        )

        self.assertEqual(result["decision"], "BLOCK")
        self.assertEqual(
            result["scans"],
            [
                {"source": "SOURCE", "status": "MISSING"},
                {"source": "BINARY", "status": "FAILED"},
                {"source": "IMAGE", "status": "CONFLICT"},
                {"source": "LOG", "status": "MISSING"},
            ],
        )
        self.assertEqual(
            result["reasons"],
            [
                {"code": "SCAN_MISSING", "source": "SOURCE"},
                {"code": "SCAN_FAILED", "source": "BINARY"},
                {"code": "SCAN_CONFLICT", "source": "IMAGE"},
                {"code": "SCAN_MISSING", "source": "LOG"},
            ],
        )

    def test_cross_source_dedup_keeps_highest_severity_and_all_refs(self) -> None:
        result = evaluate_security(
            payload(
                report(
                    "IMAGE",
                    findings=[
                        finding("CVE-1", "same-fingerprint", "LOW", "image:b"),
                        finding("CVE-1", "same-fingerprint", "CRITICAL", "image:a"),
                    ],
                ),
                report(
                    "SOURCE",
                    findings=[
                        finding("CVE-1", "same-fingerprint", "HIGH", "src:z"),
                        finding("CVE-1", "same-fingerprint", "LOW", "src:z"),
                    ],
                ),
                report(
                    "BINARY",
                    findings=[
                        finding("OTHER-RULE", "same-fingerprint", "LOW", "bin:1")
                    ],
                ),
                report("LOG"),
            )
        )

        self.assertEqual(len(result["risks"]), 2)
        merged = result["risks"][0]
        self.assertEqual(merged["severity"], "CRITICAL")
        self.assertEqual(merged["sources"], ["SOURCE", "IMAGE"])
        self.assertEqual(merged["evidence_refs"], ["image:a", "image:b", "src:z"])
        self.assertEqual(
            result["risks"][1]["rule_id"],
            "OTHER-RULE",
        )

    def test_secret_in_log_blocks_even_when_low(self) -> None:
        result = evaluate_security(
            payload(
                report("SOURCE"),
                report("BINARY"),
                report("IMAGE"),
                report(
                    "LOG",
                    findings=[
                        finding(
                            "SECRET_IN_LOG",
                            "fingerprint",
                            "LOW",
                            "event:masked",
                        )
                    ],
                ),
            )
        )

        self.assertEqual(result["decision"], "BLOCK")
        self.assertEqual(result["risks"][0]["action"], "BLOCK")
        self.assertEqual(result["reasons"][0]["code"], "SECRET_IN_LOG")

    def test_decision_priority(self) -> None:
        all_success = [report(source) for source in ("SOURCE", "BINARY", "IMAGE", "LOG")]
        review_finding = finding("RISK", "medium", "MEDIUM", "masked")

        cases = [
            (
                payload(
                    report("SOURCE"),
                    report("BINARY"),
                    report("IMAGE", findings=[review_finding]),
                    report("LOG"),
                ),
                "REVIEW",
            ),
            (
                payload(
                    report("SOURCE"),
                    report("BINARY"),
                    report("IMAGE", findings=[review_finding]),
                ),
                "WAIT",
            ),
            (
                payload(
                    report("SOURCE", findings=[review_finding]),
                    report("BINARY", status="FAILED"),
                ),
                "BLOCK",
            ),
            (
                payload(
                    *all_success,
                    report("LOG"),
                ),
                "BLOCK",
            ),
            (payload(*all_success), "PASS"),
        ]

        for test_payload, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(
                    evaluate_security(test_payload)["decision"],
                    expected,
                )

    def test_raw_excerpts_never_appear_in_output(self) -> None:
        sensitive_source = "password=source-super-secret"
        sensitive_log = "Authorization: Bearer log-super-secret"
        test_payload = payload(
            report(
                "SOURCE",
                findings=[
                    finding(
                        "HARDCODED_SECRET",
                        "source",
                        "HIGH",
                        "src:masked",
                        raw_excerpt=sensitive_source,
                    )
                ],
            ),
            report("BINARY"),
            report("IMAGE"),
            report(
                "LOG",
                findings=[
                    finding(
                        "SECRET_IN_LOG",
                        "log",
                        "LOW",
                        "event:masked",
                        raw_excerpt=sensitive_log,
                    )
                ],
            ),
        )

        rendered = json.dumps(evaluate_security(test_payload), sort_keys=True)

        self.assertNotIn(sensitive_source, rendered)
        self.assertNotIn(sensitive_log, rendered)
        self.assertNotIn("raw_excerpt", rendered)

    def test_malformed_current_report_is_never_reported_as_pass(self) -> None:
        malformed = report("SOURCE")
        del malformed["findings"]

        result = evaluate_security(payload(malformed))

        self.assertEqual(result["decision"], "BLOCK")
        self.assertEqual(result["scans"][0], {"source": "SOURCE", "status": "FAILED"})
        self.assertEqual(
            result["reasons"][0],
            {"code": "SCAN_INVALID", "source": "SOURCE"},
        )

    def test_malformed_payload_is_never_reported_as_pass(self) -> None:
        for invalid_payload in (None, {}, {"build_id": "build-42", "scan_reports": {}}):
            with self.subTest(invalid_payload=type(invalid_payload).__name__):
                result = evaluate_security(invalid_payload)  # type: ignore[arg-type]
                self.assertEqual(result["decision"], "BLOCK")
                self.assertNotEqual(result["decision"], "PASS")

    def test_input_is_not_mutated(self) -> None:
        test_payload = sample_payload()
        original = json.loads(json.dumps(test_payload))

        evaluate_security(test_payload)

        self.assertEqual(test_payload, original)

    def test_completed_evaluation_has_a_durable_audit_record(self) -> None:
        evaluate_security(payload(*[report(source) for source in (
            "SOURCE",
            "BINARY",
            "IMAGE",
            "LOG",
        )]))

        records = list(self.audit_directory.glob("audit-*.json"))
        self.assertEqual(len(records), 1)
        record = json.loads(records[0].read_text(encoding="utf-8"))
        self.assertEqual(record["state"], "COMPLETED")
        self.assertEqual(record["result"]["decision"], "PASS")
        self.assertEqual(recover_pending_evaluations(), [])

    def test_crash_leaves_recoverable_record_and_redacts_raw_excerpt(self) -> None:
        sensitive = "token=never-persist-this"
        test_payload = payload(
            report(
                "SOURCE",
                findings=[
                    finding(
                        "HARDCODED_SECRET",
                        "source",
                        "HIGH",
                        "src:masked",
                        raw_excerpt=sensitive,
                    )
                ],
            ),
            report("BINARY"),
            report("IMAGE"),
            report("LOG"),
        )

        def inspect_then_crash(_: dict) -> dict:
            records = list(self.audit_directory.glob("audit-*.json"))
            self.assertEqual(len(records), 1)
            received = json.loads(records[0].read_text(encoding="utf-8"))
            self.assertEqual(received["state"], "RECEIVED")
            self.assertNotIn(sensitive, records[0].read_text(encoding="utf-8"))
            raise RuntimeError("simulated process crash")

        with patch(
            "security_evaluator._evaluate_security_in_memory",
            side_effect=inspect_then_crash,
        ):
            with self.assertRaisesRegex(RuntimeError, "simulated process crash"):
                evaluate_security(test_payload)

        recovered = recover_pending_evaluations()

        self.assertEqual(len(recovered), 1)
        self.assertEqual(recovered[0]["status"], "RECOVERED")
        self.assertEqual(recovered[0]["decision"], "BLOCK")
        records = list(self.audit_directory.glob("audit-*.json"))
        self.assertEqual(len(records), 1)
        completed = json.loads(records[0].read_text(encoding="utf-8"))
        self.assertEqual(completed["state"], "COMPLETED")
        self.assertEqual(completed["result"]["decision"], "BLOCK")
        self.assertNotIn(sensitive, records[0].read_text(encoding="utf-8"))

    def test_persistence_failure_never_evaluates_as_pass(self) -> None:
        blocking_path = self.audit_directory / "not-a-directory"
        blocking_path.write_text("occupied", encoding="utf-8")

        with patch.dict(
            os.environ,
            {AUDIT_DIR_ENV: str(blocking_path)},
        ):
            result = evaluate_security(
                payload(*[report(source) for source in (
                    "SOURCE",
                    "BINARY",
                    "IMAGE",
                    "LOG",
                )])
            )

        self.assertEqual(result["decision"], "BLOCK")
        self.assertEqual(result["reasons"][0]["code"], "AUDIT_WRITE_FAILED")


if __name__ == "__main__":
    unittest.main()
