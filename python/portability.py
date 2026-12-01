# SPDX-License-Identifier: Apache-2.0
"""FA4/TK-style portability reference + signed benchmark receipts (absorb).

Absorbs, at source-contract level only, the portability doctrine of the
per-repo leader row (FlashAttention-4, arXiv 2603.05451: portability via
explicit, MEASURED capability declarations rather than hand-tuned
assumptions). The estate absorb action is a portability REFERENCE plus
SIGNED benchmark receipts and — per the row contract — never
speed-as-correctness.

Adapted to this repository: the "engine" of Decision-SLSA is the evaluator
itself. A portability receipt records GRADE parity of the same decision
bundle replayed by a candidate evaluator against the reference evaluator.
The verdict binds to exact grade equality; timing, if supplied, is recorded
with status REPORTED and can never substitute for or alter a verdict.

Design boundaries (honest, fail-closed):
- ``probe_evaluators()`` MEASURES evaluator availability: the Python
  reference is probed by actually grading a canary bundle; the TypeScript
  twin is honestly reported not-measurable from inside this package and is
  never guessed available.
- ``probe_machine()`` MEASURES what is measurable (cpu from the platform,
  ram via psutil when importable) and reports UNAVAILABLE for the rest —
  an unmeasured value is never invented.
- ``sign_portability_receipt`` re-computes the reference grade IN-PACKAGE
  via ``grade_decision`` (byte-identical replay is enforced at signing, not
  assumed), structurally validates the caller-supplied candidate grade,
  computes the parity verdict itself (PASS requires exact achieved-level
  and requirement-state-set equality; any mismatch is an honest FAIL), and
  chains the receipt on prev_hash with a canonical-JSON sha256 whole-record
  hash anchored at a genesis of 64 zeros.
- ``verify_receipts`` re-verifies a chain fail-closed on any host, without
  live probes.
- ``strict_load_receipts`` refuses duplicate JSON keys and NaN/Infinity
  on read.

This module touches no existing behavior: no network calls, no writes
(callers append receipts themselves).
"""

from __future__ import annotations

import hashlib
import json
import math
import platform

from evidence_doctrine import (
    LEVEL_REQUIREMENTS,
    REQUIREMENT_NAMES,
    compute_decision_bundle_sha256,
    grade_decision,
)

PORTABILITY_SCHEMA = "szl.evidence-doctrine.portability/v1"
RECEIPT_SCHEMA = "szl.evidence-doctrine.portability-receipt/v1"

PROBE_STATUS = "MEASURED"
TIMING_STATUS = "REPORTED"
UNAVAILABLE = "UNAVAILABLE"
GENESIS = "0" * 64

EVALUATORS = ("python-reference", "typescript-reference")
REFERENCE_EVALUATOR = "python-reference"
LEVELS = ("D0", "D1", "D2", "D3", "D4")
VERDICTS = ("PASS", "FAIL")

GRADE_KEYS = (
    "achieved_level",
    "satisfied_requirements",
    "blocking_requirements",
    "unverified_requirements",
    "absent_requirements",
)
GRADE_PARITY_KEYS = ("reference_grade", "candidate_grade", "verdict")
TIMING_KEYS = ("wall_ms",)
MACHINE_KEYS = ("cpu", "gpu", "ram_gb")
RECEIPT_KEYS = (
    "schema",
    "prev_hash",
    "measured_at",
    "machine",
    "evaluators_profile",
    "reference_evaluator",
    "candidate_evaluator",
    "bundle_sha256",
    "grade_parity",
    "status",
    "hash",
)
# timing / timing_status are optional; when present both must be.

CANARY_SUBJECT = "evidence-doctrine:portability:canary"
CANARY_EVALUATED_AT = "2026-07-26T07:00:00Z"


def canonical_sha256(record: dict) -> str:
    """Canonical-JSON sha256 over the exact record (repo idiom)."""
    canonical = json.dumps(
        record,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _canary_bundle() -> dict:
    evidence: dict = {}
    bundle_sha256 = compute_decision_bundle_sha256(
        CANARY_SUBJECT, CANARY_EVALUATED_AT, evidence
    )
    return {
        "identity": {
            "subject": CANARY_SUBJECT,
            "bundle_sha256": bundle_sha256,
            "evaluated_at": CANARY_EVALUATED_AT,
        },
        "evidence": evidence,
    }


def probe_evaluators() -> dict:
    """MEASURED evaluator availability profile.

    The Python reference is probed by actually grading the canary bundle;
    an evaluator is never guessed available. The TypeScript reference is
    honestly not measurable from inside this package, so it reports
    ``configured: False`` measured from this seat — never an invention.
    """
    python_configured = False
    try:
        grade_decision(_canary_bundle())
    except Exception:
        # The in-package evaluator failed its self-check: report the honest
        # measured False, never a guess.
        python_configured = False
    else:
        python_configured = True
    return {
        "schema": PORTABILITY_SCHEMA,
        "status": PROBE_STATUS,
        "evaluators": {
            "python-reference": {"configured": python_configured},
            "typescript-reference": {"configured": False},
        },
    }


def probe_machine() -> dict:
    """MEASURED machine profile; unmeasurable values report UNAVAILABLE."""
    cpu = platform.processor() or platform.machine() or ""
    machine = {
        "cpu": cpu if cpu else UNAVAILABLE,
        "gpu": UNAVAILABLE,  # no honest GPU probe exists in this package
        "ram_gb": UNAVAILABLE,
    }
    try:
        import psutil
    except ImportError:
        # psutil not installed: UNAVAILABLE is the honest measured answer.
        machine["ram_gb"] = UNAVAILABLE
    else:
        try:
            machine["ram_gb"] = round(psutil.virtual_memory().total / (1024 ** 3), 1)
        except Exception:
            # Measurement failed (permissions, partial /proc): report the
            # honest UNAVAILABLE value, never an invented number.
            machine["ram_gb"] = UNAVAILABLE
    return machine


def _validate_measured_at(value: object) -> None:
    if not isinstance(value, str) or not (value.endswith("Z") and "T" in value):
        raise ValueError(
            f"measured_at must be a UTC ISO-8601 string ending in Z, got {value!r}"
        )


def _validate_machine(machine: dict) -> None:
    if not isinstance(machine, dict):
        raise ValueError("machine must be a dict")
    unknown = sorted(set(machine) - set(MACHINE_KEYS))
    missing = sorted(set(MACHINE_KEYS) - set(machine))
    if missing:
        raise ValueError(f"machine missing required keys: {missing}")
    if unknown:
        raise ValueError(f"machine carries unknown keys: {unknown}")
    for key in ("cpu", "gpu"):
        if not isinstance(machine[key], str) or not machine[key]:
            raise ValueError(
                f"machine field {key!r} must be a non-empty string (or {UNAVAILABLE!r})"
            )
    ram = machine["ram_gb"]
    if isinstance(ram, str):
        if ram != UNAVAILABLE:
            raise ValueError(
                f"machine ram_gb must be a number or {UNAVAILABLE!r}"
            )
    elif isinstance(ram, bool) or not isinstance(ram, (int, float)):
        raise ValueError(f"machine ram_gb must be a number or {UNAVAILABLE!r}")
    elif not math.isfinite(ram) or ram < 0:
        raise ValueError("machine ram_gb must be finite and >= 0")


def _validate_evaluator_names(reference_evaluator: object, candidate_evaluator: object) -> None:
    if not isinstance(reference_evaluator, str) or reference_evaluator not in EVALUATORS:
        raise ValueError(
            f"reference_evaluator must be one of {EVALUATORS}, got {reference_evaluator!r}"
        )
    if not isinstance(candidate_evaluator, str) or candidate_evaluator not in EVALUATORS:
        raise ValueError(
            f"candidate_evaluator must be one of {EVALUATORS}, got {candidate_evaluator!r}"
        )


def _validate_requirement_list(value: object, label: str) -> list:
    if not isinstance(value, list):
        raise ValueError(f"{label} must be a list of requirement names")
    for name in value:
        if not isinstance(name, str) or name not in REQUIREMENT_NAMES:
            raise ValueError(f"{label} contains unknown requirement {name!r}")
    if len(set(value)) != len(value):
        raise ValueError(f"{label} contains duplicate requirements")
    return sorted(value)


def _expected_level(satisfied: frozenset) -> str:
    achieved = "D0"
    for level, requirements in LEVEL_REQUIREMENTS.items():
        if all(name in satisfied for name in requirements):
            achieved = level
        else:
            break
    return achieved


def canonical_grade(grade: object, label: str) -> dict:
    """Validate a grade record structurally and return its canonical form.

    Fail-closed: exact key set, a known achieved level, well-formed
    requirement lists where the three state lists (satisfied / unverified /
    absent) cover every requirement exactly once, blocking_requirements
    mirroring the unsatisfied requirements of the first blocked level
    (exactly the ``grade_decision`` construction), and an achieved level
    consistent with the satisfied set. The canonical form sorts every
    requirement list so parity is order-insensitive across implementations.
    """
    if not isinstance(grade, dict):
        raise ValueError(f"{label} must be a dict")
    unknown = sorted(set(grade) - set(GRADE_KEYS))
    missing = sorted(set(GRADE_KEYS) - set(grade))
    if missing:
        raise ValueError(f"{label} missing required keys: {missing}")
    if unknown:
        raise ValueError(f"{label} carries unknown keys: {unknown}")
    if grade["achieved_level"] not in LEVELS:
        raise ValueError(
            f"{label} achieved_level must be one of {LEVELS}, got {grade['achieved_level']!r}"
        )
    satisfied = _validate_requirement_list(grade["satisfied_requirements"], f"{label} satisfied_requirements")
    blocking = _validate_requirement_list(grade["blocking_requirements"], f"{label} blocking_requirements")
    unverified = _validate_requirement_list(grade["unverified_requirements"], f"{label} unverified_requirements")
    absent = _validate_requirement_list(grade["absent_requirements"], f"{label} absent_requirements")
    # The three state lists cover every requirement exactly once.
    if sorted(satisfied + unverified + absent) != sorted(REQUIREMENT_NAMES):
        raise ValueError(
            f"{label} requirement state lists must cover the known "
            f"requirements exactly once"
        )
    if _expected_level(frozenset(satisfied)) != grade["achieved_level"]:
        raise ValueError(
            f"{label} achieved_level {grade['achieved_level']!r} is inconsistent "
            f"with its satisfied_requirements set"
        )
    # blocking_requirements mirrors grade_decision: the unsatisfied
    # requirements of the first blocked level (empty when all are satisfied).
    unsatisfied = set(unverified) | set(absent)
    if any(name not in unsatisfied for name in blocking):
        raise ValueError(
            f"{label} blocking_requirements must be unsatisfied requirements"
        )
    if grade["achieved_level"] == "D4":
        expected_blocking: list = []
    else:
        first_blocked = next(
            level
            for level, requirements in LEVEL_REQUIREMENTS.items()
            if any(name not in satisfied for name in requirements)
        )
        expected_blocking = sorted(
            name
            for name in LEVEL_REQUIREMENTS[first_blocked]
            if name not in satisfied
        )
    if sorted(blocking) != expected_blocking:
        raise ValueError(
            f"{label} blocking_requirements must mirror the unsatisfied "
            f"requirements of the first blocked level"
        )
    return {
        "achieved_level": grade["achieved_level"],
        "satisfied_requirements": satisfied,
        "blocking_requirements": blocking,
        "unverified_requirements": unverified,
        "absent_requirements": absent,
    }


def grade_to_record(result) -> dict:
    """Canonical grade record from a ``GradeResult``."""
    return canonical_grade(
        {
            "achieved_level": result.achieved_level,
            "satisfied_requirements": list(result.satisfied_requirements),
            "blocking_requirements": list(result.blocking_requirements),
            "unverified_requirements": list(result.unverified_requirements),
            "absent_requirements": list(result.absent_requirements),
        },
        "grade result",
    )


def _validate_grade_parity(grade_parity: dict) -> dict:
    if not isinstance(grade_parity, dict):
        raise ValueError("grade_parity must be a dict")
    unknown = sorted(set(grade_parity) - set(GRADE_PARITY_KEYS))
    missing = sorted(set(GRADE_PARITY_KEYS) - set(grade_parity))
    if missing:
        raise ValueError(
            f"grade_parity missing required keys: {missing} "
            f"(timing can never substitute for grade parity)"
        )
    if unknown:
        raise ValueError(f"grade_parity carries unknown keys: {unknown}")
    reference = canonical_grade(grade_parity["reference_grade"], "reference_grade")
    candidate = canonical_grade(grade_parity["candidate_grade"], "candidate_grade")
    verdict = grade_parity["verdict"]
    if verdict not in VERDICTS:
        raise ValueError(f"verdict must be one of {VERDICTS}, got {verdict!r}")
    computed = "PASS" if reference == candidate else "FAIL"
    if verdict != computed:
        raise ValueError(
            f"refusing verdict {verdict!r}: the recorded grades compute to {computed!r} "
            f"(no manufactured green, no concealed failure)"
        )
    return {
        "reference_grade": reference,
        "candidate_grade": candidate,
        "verdict": verdict,
    }


def _validate_timing(timing: dict) -> dict:
    if not isinstance(timing, dict):
        raise ValueError("timing must be a dict")
    unknown = sorted(set(timing) - set(TIMING_KEYS))
    missing = sorted(set(TIMING_KEYS) - set(timing))
    if missing:
        raise ValueError(f"timing missing required keys: {missing}")
    if unknown:
        raise ValueError(f"timing carries unknown keys: {unknown}")
    wall_ms = timing["wall_ms"]
    if isinstance(wall_ms, bool) or not isinstance(wall_ms, (int, float)):
        raise ValueError("timing wall_ms must be a number")
    if not math.isfinite(wall_ms) or wall_ms < 0:
        raise ValueError("timing wall_ms must be finite and >= 0")
    return dict(timing)


def _validate_bundle_sha256(value: object) -> None:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(c not in "0123456789abcdef" for c in value)
    ):
        raise ValueError("bundle_sha256 must be a 64-hex sha256 of the decision bundle")


def _no_duplicate_keys(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise ValueError(f"duplicate JSON key {key!r} refused")
        seen[key] = value
    return seen


def _no_constants(const):
    raise ValueError(f"non-finite JSON constant {const!r} refused")


def strict_load_receipts(text: str) -> list:
    """Parse JSONL receipt records fail-closed: one record per non-empty
    line; duplicate JSON keys and NaN/Infinity constants are refused,
    never silently coerced."""
    if not isinstance(text, str):
        raise ValueError("receipt data must be a string")
    records = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            record = json.loads(
                stripped,
                object_pairs_hook=_no_duplicate_keys,
                parse_constant=_no_constants,
            )
        except ValueError as exc:
            raise ValueError(f"receipt line {line_number} refused: {exc}") from exc
        records.append(record)
    return records


def sign_portability_receipt(
    prev_hash: str,
    measured_at: str,
    candidate_evaluator: str,
    bundle: dict,
    candidate_grade: dict,
    machine: dict | None = None,
    timing: dict | None = None,
) -> dict:
    """Sign one portability receipt with an in-package byte-identical replay.

    Fail-closed: the REFERENCE grade is re-computed here via
    ``grade_decision`` on the supplied bundle (a tampered or invalid bundle
    is refused by the evaluator itself), the candidate grade is structurally
    validated, and the parity verdict is COMPUTED — PASS requires exact
    achieved-level and requirement-state-set equality, any mismatch is an
    honest FAIL that is always allowed to be recorded. The receipt chains on
    prev_hash with a canonical-JSON sha256 whole-record hash. Timing, if
    supplied, is REPORTED and structurally unable to influence the verdict.
    """
    if (
        not isinstance(prev_hash, str)
        or len(prev_hash) != 64
        or any(c not in "0123456789abcdef" for c in prev_hash)
    ):
        raise ValueError("prev_hash must be a 64-hex digest (or GENESIS)")
    _validate_measured_at(measured_at)
    _validate_evaluator_names(REFERENCE_EVALUATOR, candidate_evaluator)
    if not isinstance(bundle, dict):
        raise ValueError("bundle must be a decision bundle mapping")
    # Byte-identical in-package replay of the reference evaluator: any
    # bundle defect raises here, before a receipt can exist.
    reference_result = grade_decision(bundle)
    reference_grade = grade_to_record(reference_result)
    bundle_sha256 = str(bundle["identity"]["bundle_sha256"])
    _validate_bundle_sha256(bundle_sha256)
    candidate_canonical = canonical_grade(candidate_grade, "candidate_grade")
    verdict = "PASS" if reference_grade == candidate_canonical else "FAIL"
    grade_parity = {
        "reference_grade": reference_grade,
        "candidate_grade": candidate_canonical,
        "verdict": verdict,
    }
    clean_parity = _validate_grade_parity(grade_parity)
    evaluators_profile = probe_evaluators()
    if not evaluators_profile["evaluators"][REFERENCE_EVALUATOR]["configured"]:
        raise ValueError(
            "the reference evaluator failed its self-check at signing time; "
            "a receipt never attests a replay by an unavailable evaluator"
        )
    if machine is None:
        machine = probe_machine()
    _validate_machine(machine)
    receipt = {
        "schema": RECEIPT_SCHEMA,
        "prev_hash": prev_hash,
        "measured_at": measured_at,
        "machine": dict(machine),
        "evaluators_profile": evaluators_profile,
        "reference_evaluator": REFERENCE_EVALUATOR,
        "candidate_evaluator": candidate_evaluator,
        "bundle_sha256": bundle_sha256,
        "grade_parity": clean_parity,
        "status": clean_parity["verdict"],
    }
    if timing is not None:
        receipt["timing"] = _validate_timing(timing)
        receipt["timing_status"] = TIMING_STATUS
    body = {k: v for k, v in receipt.items() if k != "hash"}
    receipt["hash"] = canonical_sha256(body)
    return receipt


def verify_receipts(receipts: list) -> None:
    """Verify a receipt chain fail-closed (no live probes needed).

    Portability contract: a receipt signed on one host verifies on every
    other host. Whole-record tamper detection via the canonical sha256,
    genesis-anchored prev_hash links, exact key-set schema, and per-field
    validation of measured_at / evaluators / machine / grade parity /
    timing, with the verdict recomputed from the recorded grades.
    """
    if not isinstance(receipts, list):
        raise ValueError("receipts must be a list")
    expected_prev = GENESIS
    for position, receipt in enumerate(receipts):
        if not isinstance(receipt, dict):
            raise ValueError(f"receipt {position} must be a dict")
        allowed = set(RECEIPT_KEYS)
        if "timing" in receipt or "timing_status" in receipt:
            allowed = allowed | {"timing", "timing_status"}
        unknown = sorted(set(receipt) - allowed)
        if unknown:
            raise ValueError(f"receipt {position} carries unknown keys: {unknown}")
        missing = sorted(set(RECEIPT_KEYS) - set(receipt))
        if missing:
            raise ValueError(f"receipt {position} missing required keys: {missing}")
        if receipt.get("schema") != RECEIPT_SCHEMA:
            raise ValueError(f"receipt {position} schema must be {RECEIPT_SCHEMA!r}")
        if receipt.get("prev_hash") != expected_prev:
            raise ValueError(
                f"receipt {position}: chain link broken (prev_hash mismatch)"
            )
        body = {k: v for k, v in receipt.items() if k != "hash"}
        if canonical_sha256(body) != receipt.get("hash"):
            raise ValueError(f"receipt {position}: hash mismatch (tampered)")
        _validate_measured_at(receipt["measured_at"])
        _validate_evaluator_names(
            receipt["reference_evaluator"], receipt["candidate_evaluator"]
        )
        _validate_bundle_sha256(receipt["bundle_sha256"])
        parity = _validate_grade_parity(receipt["grade_parity"])
        if receipt.get("status") != parity["verdict"]:
            raise ValueError(
                f"receipt {position}: status must mirror grade_parity verdict"
            )
        _validate_machine(receipt["machine"])
        profile = receipt.get("evaluators_profile")
        if (
            not isinstance(profile, dict)
            or profile.get("status") != PROBE_STATUS
            or profile.get("schema") != PORTABILITY_SCHEMA
            or not isinstance(profile.get("evaluators"), dict)
        ):
            raise ValueError(
                f"receipt {position}: evaluators_profile must be a {PROBE_STATUS} probe result"
            )
        for evaluator, entry in profile["evaluators"].items():
            if (
                evaluator not in EVALUATORS
                or not isinstance(entry, dict)
                or not isinstance(entry.get("configured"), bool)
            ):
                raise ValueError(
                    f"receipt {position}: evaluators_profile entry {evaluator!r} "
                    f"is not a valid evaluator probe"
                )
        if "timing" in receipt or "timing_status" in receipt:
            if not ("timing" in receipt and "timing_status" in receipt):
                raise ValueError(
                    f"receipt {position}: timing and timing_status must appear together"
                )
            if receipt["timing_status"] != TIMING_STATUS:
                raise ValueError(
                    f"receipt {position}: timing_status must be {TIMING_STATUS!r}"
                )
            _validate_timing(receipt["timing"])
        expected_prev = receipt["hash"]
