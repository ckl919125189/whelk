"""Fail-closed aggregation of structured security scan reports."""

from __future__ import annotations

import json
import os
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SCAN_ORDER = ("SOURCE", "BINARY", "IMAGE", "LOG")
SCAN_POSITION = {source: index for index, source in enumerate(SCAN_ORDER)}

SEVERITY_RANK = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}

AUDIT_DIR_ENV = "SECURITY_AUDIT_DIR"
DEFAULT_AUDIT_DIR = ".security-audit"


def _base_result(
    decision: str,
    scans: list[dict[str, str]],
    risks: list[dict[str, Any]] | None = None,
    reasons: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "decision": decision,
        "scans": scans,
        "risks": risks or [],
        "reasons": reasons or [],
    }


def _malformed_payload(reason: str) -> dict[str, Any]:
    """Return a safe result when current-build reports cannot be identified."""

    scans = [{"source": source, "status": "MISSING"} for source in SCAN_ORDER]
    return _base_result(
        "BLOCK",
        scans,
        reasons=[
            {
                "code": "MALFORMED_INPUT",
                "detail": reason,
            }
        ],
    )


def _validate_finding(finding: Any) -> tuple[str, str, str, str] | None:
    """Return trusted finding fields, or None when the finding is malformed."""

    if not isinstance(finding, dict):
        return None

    rule_id = finding.get("rule_id")
    fingerprint = finding.get("fingerprint")
    severity = finding.get("severity")
    evidence_ref = finding.get("evidence_ref")

    if not isinstance(rule_id, str) or not rule_id:
        return None
    if not isinstance(fingerprint, str) or not fingerprint:
        return None
    if severity not in SEVERITY_RANK:
        return None
    if not isinstance(evidence_ref, str) or not evidence_ref:
        return None

    return rule_id, fingerprint, severity, evidence_ref


def _action_for(rule_id: str, severity: str, sources: set[str]) -> str:
    if rule_id == "SECRET_IN_LOG" and "LOG" in sources:
        return "BLOCK"
    if severity in {"CRITICAL", "HIGH"}:
        return "BLOCK"
    if severity == "MEDIUM":
        return "REVIEW"
    return "PASS"


def _risk_reason(risk: dict[str, Any]) -> dict[str, str]:
    if (
        risk["rule_id"] == "SECRET_IN_LOG"
        and "LOG" in risk["sources"]
    ):
        code = "SECRET_IN_LOG"
    elif risk["severity"] == "CRITICAL":
        code = "CRITICAL_SEVERITY"
    elif risk["severity"] == "HIGH":
        code = "HIGH_SEVERITY"
    else:
        code = "REVIEW_REQUIRED"

    return {
        "code": code,
        "rule_id": risk["rule_id"],
        "fingerprint": risk["fingerprint"],
    }


def _evaluate_security_in_memory(payload: dict) -> dict:
    """汇总当前构建的安全监测结果并返回发布建议。

    Only reports whose ``build_id`` exactly matches the payload build are
    considered. Malformed reports or findings are treated as unusable and
    cause a fail-closed ``BLOCK`` decision. Raw source and log excerpts are
    never copied into the result.
    """

    if not isinstance(payload, dict):
        return _malformed_payload("payload must be a JSON object")

    build_id = payload.get("build_id")
    scan_reports = payload.get("scan_reports")
    if not isinstance(build_id, str) or not build_id:
        return _malformed_payload("build_id must be a non-empty string")
    if not isinstance(scan_reports, list):
        return _malformed_payload("scan_reports must be a list")

    reports_by_source: dict[str, list[dict[str, Any]]] = {
        source: [] for source in SCAN_ORDER
    }
    input_reasons: list[dict[str, Any]] = []

    for report_index, report in enumerate(scan_reports):
        if not isinstance(report, dict):
            input_reasons.append(
                {
                    "code": "MALFORMED_REPORT",
                    "report_index": report_index,
                }
            )
            continue

        report_build_id = report.get("build_id")
        if not isinstance(report_build_id, str) or not report_build_id:
            input_reasons.append(
                {
                    "code": "MALFORMED_REPORT",
                    "report_index": report_index,
                }
            )
            continue

        # Reports for older builds are ignored before any other field is used.
        if report_build_id != build_id:
            continue

        source = report.get("source")
        if source not in SCAN_ORDER:
            input_reasons.append(
                {
                    "code": "MALFORMED_REPORT",
                    "report_index": report_index,
                }
            )
            continue

        reports_by_source[source].append(report)

    scan_statuses: dict[str, str] = {}
    invalid_sources: set[str] = set()
    aggregated: dict[
        tuple[str, str],
        {"severity": str, "sources": set[str], "evidence_refs": set[str]},
    ] = {}

    for source in SCAN_ORDER:
        current_reports = reports_by_source[source]

        if not current_reports:
            scan_statuses[source] = "MISSING"
            continue

        if len(current_reports) > 1:
            scan_statuses[source] = "CONFLICT"
            continue

        report = current_reports[0]
        report_status = report.get("status")

        if report_status == "FAILED":
            scan_statuses[source] = "FAILED"
            continue

        if report_status != "SUCCESS":
            scan_statuses[source] = "FAILED"
            invalid_sources.add(source)
            continue

        findings = report.get("findings")
        if not isinstance(findings, list):
            scan_statuses[source] = "FAILED"
            invalid_sources.add(source)
            continue

        validated_findings = [_validate_finding(finding) for finding in findings]
        if any(finding is None for finding in validated_findings):
            scan_statuses[source] = "FAILED"
            invalid_sources.add(source)
            continue

        scan_statuses[source] = "SUCCESS"
        for validated in validated_findings:
            # The None check above makes this assertion true, while retaining
            # the explicit narrowing needed by type checkers.
            assert validated is not None
            rule_id, fingerprint, severity, evidence_ref = validated
            key = (rule_id, fingerprint)

            if key not in aggregated:
                aggregated[key] = {
                    "severity": severity,
                    "sources": set(),
                    "evidence_refs": set(),
                }

            risk = aggregated[key]
            if SEVERITY_RANK[severity] > SEVERITY_RANK[risk["severity"]]:
                risk["severity"] = severity
            risk["sources"].add(source)
            risk["evidence_refs"].add(evidence_ref)

    risks: list[dict[str, Any]] = []
    for (rule_id, fingerprint), risk in sorted(aggregated.items()):
        sources = sorted(risk["sources"], key=SCAN_POSITION.__getitem__)
        evidence_refs = sorted(risk["evidence_refs"])
        risks.append(
            {
                "rule_id": rule_id,
                "fingerprint": fingerprint,
                "severity": risk["severity"],
                "sources": sources,
                "evidence_refs": evidence_refs,
                "action": _action_for(rule_id, risk["severity"], risk["sources"]),
            }
        )

    reasons: list[dict[str, Any]] = list(input_reasons)
    for source in SCAN_ORDER:
        status = scan_statuses[source]
        if source in invalid_sources:
            reasons.append({"code": "SCAN_INVALID", "source": source})
        elif status == "FAILED":
            reasons.append({"code": "SCAN_FAILED", "source": source})
        elif status == "CONFLICT":
            reasons.append({"code": "SCAN_CONFLICT", "source": source})
        elif status == "MISSING":
            reasons.append({"code": "SCAN_MISSING", "source": source})

    reasons.extend(
        _risk_reason(risk) for risk in risks if risk["action"] != "PASS"
    )

    scans = [
        {"source": source, "status": scan_statuses[source]}
        for source in SCAN_ORDER
    ]
    statuses = set(scan_statuses.values())

    if input_reasons or statuses.intersection({"FAILED", "CONFLICT"}):
        decision = "BLOCK"
    elif any(risk["action"] == "BLOCK" for risk in risks):
        decision = "BLOCK"
    elif "MISSING" in statuses:
        decision = "WAIT"
    elif any(risk["action"] == "REVIEW" for risk in risks):
        decision = "REVIEW"
    else:
        decision = "PASS"

    return _base_result(decision, scans, risks, reasons)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _audit_safe_value(value: Any) -> Any:
    """Copy JSON-like input while removing fields with raw sensitive text."""

    if isinstance(value, dict):
        return {
            key: _audit_safe_value(item)
            for key, item in value.items()
            if key != "raw_excerpt"
        }
    if isinstance(value, list):
        return [_audit_safe_value(item) for item in value]
    return value


def _audit_directory(storage_dir: str | Path | None = None) -> Path:
    if storage_dir is not None:
        return Path(storage_dir).expanduser()
    configured = os.environ.get(AUDIT_DIR_ENV)
    if configured:
        return Path(configured).expanduser()
    return Path.cwd() / DEFAULT_AUDIT_DIR


def _write_audit_record(path: Path, record: dict[str, Any]) -> None:
    """Atomically replace an audit record and flush it to durable storage."""

    file_descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=path.parent,
    )
    try:
        os.fchmod(file_descriptor, 0o600)
        with os.fdopen(file_descriptor, "w", encoding="utf-8") as stream:
            json.dump(record, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_name, path)

        directory_descriptor = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_descriptor)
        finally:
            os.close(directory_descriptor)
    except BaseException:
        try:
            os.close(file_descriptor)
        except OSError:
            pass
        Path(temporary_name).unlink(missing_ok=True)
        raise


class _AuditStore:
    def __init__(self, storage_dir: str | Path | None = None) -> None:
        self.directory = _audit_directory(storage_dir)
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)

    def receive(self, payload: dict) -> str:
        """Persist the received input before any evaluation starts."""

        audit_id = uuid.uuid4().hex
        record = {
            "schema_version": 1,
            "audit_id": audit_id,
            "state": "RECEIVED",
            "received_at": _utc_now(),
            "payload": _audit_safe_value(payload),
        }
        _write_audit_record(self._path(audit_id), record)
        return audit_id

    def complete(self, audit_id: str, result: dict[str, Any]) -> None:
        record = self.load(audit_id)
        record["state"] = "COMPLETED"
        record["completed_at"] = _utc_now()
        record["result"] = result
        _write_audit_record(self._path(audit_id), record)

    def load(self, audit_id: str) -> dict[str, Any]:
        with self._path(audit_id).open(encoding="utf-8") as stream:
            record = json.load(stream)
        if not isinstance(record, dict):
            raise ValueError("audit record must be a JSON object")
        if record.get("audit_id") != audit_id:
            raise ValueError("audit record id does not match its filename")
        if "payload" not in record:
            raise ValueError("audit record has no payload")
        return record

    def pending_ids(self) -> list[str]:
        pending = []
        for path in sorted(self.directory.glob("audit-*.json")):
            try:
                with path.open(encoding="utf-8") as stream:
                    record = json.load(stream)
            except (OSError, json.JSONDecodeError, ValueError):
                continue
            if (
                isinstance(record, dict)
                and record.get("state") == "RECEIVED"
                and isinstance(record.get("audit_id"), str)
            ):
                pending.append(record["audit_id"])
        return pending

    def _path(self, audit_id: str) -> Path:
        return self.directory / f"audit-{audit_id}.json"


def _persistence_failure() -> dict[str, Any]:
    scans = [{"source": source, "status": "MISSING"} for source in SCAN_ORDER]
    return _base_result(
        "BLOCK",
        scans,
        reasons=[
            {
                "code": "AUDIT_WRITE_FAILED",
                "detail": "input could not be persisted before evaluation",
            }
        ],
    )


def evaluate_security(payload: dict) -> dict:
    """持久化当前输入后汇总扫描结果，并返回发布建议。

    The input is written atomically as a local JSON audit record before
    evaluation starts. A process crash therefore leaves a ``RECEIVED`` audit
    record that can be retried with :func:`recover_pending_evaluations`.
    Sensitive ``raw_excerpt`` fields are removed before persistence.
    """

    try:
        store = _AuditStore()
        audit_id = store.receive(payload)
    except (OSError, TypeError, ValueError):
        return _persistence_failure()

    result = _evaluate_security_in_memory(payload)

    try:
        store.complete(audit_id, result)
    except (OSError, TypeError, ValueError):
        result["decision"] = "BLOCK"
        result.setdefault("reasons", []).append(
            {
                "code": "AUDIT_COMPLETION_FAILED",
                "detail": "the pending audit record can be recovered",
            }
        )

    return result


def recover_pending_evaluations(
    storage_dir: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Recover audit records left pending by an interrupted evaluation."""

    store = _AuditStore(storage_dir)
    recovered: list[dict[str, Any]] = []

    for audit_id in store.pending_ids():
        record = store.load(audit_id)
        payload = record["payload"]
        result = _evaluate_security_in_memory(payload)
        store.complete(audit_id, result)
        recovered.append(
            {
                "audit_id": audit_id,
                "status": "RECOVERED",
                "decision": result["decision"],
            }
        )

    return recovered
