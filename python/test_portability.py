# SPDX-License-Identifier: Apache-2.0

import copy
import json
import unittest

from evidence_doctrine import (
    LEVEL_REQUIREMENTS,
    compute_decision_bundle_sha256,
    grade_decision,
)
from portability import (
    GENESIS,
    GRADE_KEYS,
    LEVELS,
    MACHINE_KEYS,
    RECEIPT_KEYS,
    TIMING_STATUS,
    UNAVAILABLE,
    canonical_grade,
    canonical_sha256,
    grade_to_record,
    probe_evaluators,
    probe_machine,
    sign_portability_receipt,
    strict_load_receipts,
    verify_receipts,
)

SUBJECT = "decision:portability:fixture:001"
EVALUATED_AT = "2026-07-26T07:00:00Z"


def bundle(evidence: dict) -> dict:
    return {
        "identity": {
            "subject": SUBJECT,
            "bundle_sha256": compute_decision_bundle_sha256(
                SUBJECT, EVALUATED_AT, evidence
            ),
            "evaluated_at": EVALUATED_AT,
        },
        "evidence": evidence,
    }


def verified_through(level: str) -> dict:
    if level == "D0":
        return {}
    evidence = {}
    for current, requirements in LEVEL_REQUIREMENTS.items():
        evidence.update({requirement: "VERIFIED" for requirement in requirements})
        if current == level:
            break
    return evidence


def grade_record_for(evidence: dict) -> dict:
    return grade_to_record(grade_decision(bundle(evidence)))


class ProbeTests(unittest.TestCase):
    def test_probe_evaluators_is_measured(self):
        profile = probe_evaluators()
        self.assertEqual(profile["schema"], "szl.evidence-doctrine.portability/v1")
        self.assertEqual(profile["status"], "MEASURED")
        self.assertTrue(profile["evaluators"]["python-reference"]["configured"])

    def test_typescript_reference_is_honestly_unmeasurable(self):
        profile = probe_evaluators()
        self.assertFalse(profile["evaluators"]["typescript-reference"]["configured"])

    def test_probe_machine_reports_exact_keys(self):
        machine = probe_machine()
        self.assertEqual(sorted(machine), sorted(MACHINE_KEYS))

    def test_probe_machine_never_invents_values(self):
        machine = probe_machine()
        for key in ("cpu", "gpu"):
            self.assertTrue(isinstance(machine[key], str) and machine[key])
        ram = machine["ram_gb"]
        self.assertTrue(
            ram == UNAVAILABLE
            or (isinstance(ram, (int, float)) and not isinstance(ram, bool) and ram >= 0)
        )


class CanonicalGradeTests(unittest.TestCase):
    def test_canonical_grade_sorts_requirement_lists(self):
        record = grade_record_for(verified_through("D2"))
        shuffled = dict(record)
        shuffled["satisfied_requirements"] = list(
            reversed(record["satisfied_requirements"])
        )
        self.assertEqual(canonical_grade(shuffled, "g"), record)

    def test_canonical_grade_refuses_unknown_keys(self):
        record = grade_record_for(verified_through("D1"))
        bad = dict(record)
        bad["surprise"] = True
        with self.assertRaisesRegex(ValueError, "unknown keys"):
            canonical_grade(bad, "g")

    def test_canonical_grade_refuses_missing_keys(self):
        record = grade_record_for(verified_through("D1"))
        bad = {k: v for k, v in record.items() if k != "absent_requirements"}
        with self.assertRaisesRegex(ValueError, "missing required keys"):
            canonical_grade(bad, "g")

    def test_canonical_grade_refuses_unknown_level(self):
        record = grade_record_for(verified_through("D1"))
        bad = dict(record)
        bad["achieved_level"] = "D9"
        with self.assertRaisesRegex(ValueError, "achieved_level"):
            canonical_grade(bad, "g")

    def test_canonical_grade_refuses_duplicate_requirements(self):
        record = grade_record_for(verified_through("D1"))
        bad = copy.deepcopy(record)
        bad["satisfied_requirements"].append(bad["satisfied_requirements"][0])
        bad["absent_requirements"].pop()
        with self.assertRaisesRegex(ValueError, "duplicate"):
            canonical_grade(bad, "g")

    def test_canonical_grade_refuses_broken_state_coverage(self):
        record = grade_record_for(verified_through("D1"))
        bad = copy.deepcopy(record)
        bad["absent_requirements"].pop()
        with self.assertRaisesRegex(ValueError, "cover the known requirements"):
            canonical_grade(bad, "g")

    def test_canonical_grade_refuses_forged_blocking(self):
        record = grade_record_for(verified_through("D1"))
        bad = copy.deepcopy(record)
        # Move a first-blocked-level requirement out of blocking while it is
        # still unsatisfied: the blocking mirror is broken.
        bad["blocking_requirements"] = sorted(
            name for name in bad["blocking_requirements"] if name != "signature_verified"
        )
        with self.assertRaisesRegex(ValueError, "first blocked level"):
            canonical_grade(bad, "g")

    def test_canonical_grade_refuses_inconsistent_level(self):
        record = grade_record_for(verified_through("D2"))
        bad = copy.deepcopy(record)
        bad["satisfied_requirements"].remove("signature_verified")
        bad["unverified_requirements"].append("signature_verified")
        with self.assertRaisesRegex(ValueError, "inconsistent"):
            canonical_grade(bad, "g")

    def test_canonical_grade_accepts_every_real_level(self):
        for level in LEVELS:
            self.assertEqual(grade_record_for(verified_through(level))["achieved_level"], level)
        self.assertEqual(grade_record_for({})["achieved_level"], "D0")


class SignTests(unittest.TestCase):
    def test_sign_pass_receipt(self):
        evidence = verified_through("D2")
        receipt = sign_portability_receipt(
            prev_hash=GENESIS,
            measured_at="2026-12-01T05:00:00Z",
            candidate_evaluator="python-reference",
            bundle=bundle(evidence),
            candidate_grade=grade_record_for(evidence),
        )
        self.assertEqual(receipt["schema"], "szl.evidence-doctrine.portability-receipt/v1")
        self.assertEqual(receipt["prev_hash"], GENESIS)
        self.assertEqual(receipt["grade_parity"]["verdict"], "PASS")
        self.assertEqual(receipt["status"], "PASS")
        body = {k: v for k, v in receipt.items() if k != "hash"}
        self.assertEqual(receipt["hash"], canonical_sha256(body))
        self.assertEqual(sorted(receipt), sorted(RECEIPT_KEYS))

    def test_sign_records_honest_fail(self):
        reference_evidence = verified_through("D2")
        candidate_evidence = verified_through("D1")
        receipt = sign_portability_receipt(
            prev_hash=GENESIS,
            measured_at="2026-12-01T05:00:00Z",
            candidate_evaluator="python-reference",
            bundle=bundle(reference_evidence),
            candidate_grade=grade_record_for(candidate_evidence),
        )
        self.assertEqual(receipt["grade_parity"]["verdict"], "FAIL")
        self.assertEqual(receipt["status"], "FAIL")

    def test_sign_enforces_in_package_reference_replay(self):
        evidence = verified_through("D2")
        # A tampered bundle is refused by the evaluator itself before any
        # receipt can exist: byte-identical replay is enforced, not assumed.
        tampered = bundle(evidence)
        tampered["evidence"]["inputs_recorded"] = "UNVERIFIED"
        with self.assertRaises(TypeError):
            sign_portability_receipt(
                prev_hash=GENESIS,
                measured_at="2026-12-01T05:00:00Z",
                candidate_evaluator="python-reference",
                bundle=tampered,
                candidate_grade=grade_record_for(evidence),
            )

    def test_sign_refuses_bad_prev_hash(self):
        evidence = verified_through("D1")
        for bad in ("", "0" * 63, "z" * 64, 0):
            with self.assertRaisesRegex(ValueError, "prev_hash"):
                sign_portability_receipt(
                    prev_hash=bad,
                    measured_at="2026-12-01T05:00:00Z",
                    candidate_evaluator="python-reference",
                    bundle=bundle(evidence),
                    candidate_grade=grade_record_for(evidence),
                )

    def test_sign_refuses_bad_measured_at(self):
        evidence = verified_through("D1")
        for bad in ("", "2026-12-01 05:00:00", "2026-12-01T05:00:00+01:00", None):
            with self.assertRaisesRegex(ValueError, "measured_at"):
                sign_portability_receipt(
                    prev_hash=GENESIS,
                    measured_at=bad,
                    candidate_evaluator="python-reference",
                    bundle=bundle(evidence),
                    candidate_grade=grade_record_for(evidence),
                )

    def test_sign_refuses_unknown_evaluator(self):
        evidence = verified_through("D1")
        with self.assertRaisesRegex(ValueError, "candidate_evaluator"):
            sign_portability_receipt(
                prev_hash=GENESIS,
                measured_at="2026-12-01T05:00:00Z",
                candidate_evaluator="rust-reference",
                bundle=bundle(evidence),
                candidate_grade=grade_record_for(evidence),
            )

    def test_sign_refuses_bad_machine(self):
        evidence = verified_through("D1")
        # LAP65 device-gate lesson: ram_gb must be a number or UNAVAILABLE.
        for bad_ram in ("16", True, -4, float("nan"), "missing"):
            with self.assertRaisesRegex(ValueError, "ram_gb"):
                sign_portability_receipt(
                    prev_hash=GENESIS,
                    measured_at="2026-12-01T05:00:00Z",
                    candidate_evaluator="python-reference",
                    bundle=bundle(evidence),
                    candidate_grade=grade_record_for(evidence),
                    machine={"cpu": "x", "gpu": UNAVAILABLE, "ram_gb": bad_ram},
                )

    def test_sign_accepts_honest_unavailable_machine(self):
        evidence = verified_through("D1")
        receipt = sign_portability_receipt(
            prev_hash=GENESIS,
            measured_at="2026-12-01T05:00:00Z",
            candidate_evaluator="python-reference",
            bundle=bundle(evidence),
            candidate_grade=grade_record_for(evidence),
            machine={"cpu": "x", "gpu": UNAVAILABLE, "ram_gb": UNAVAILABLE},
        )
        self.assertEqual(receipt["machine"]["ram_gb"], UNAVAILABLE)

    def test_sign_timing_is_reported_and_optional(self):
        evidence = verified_through("D1")
        with_timing = sign_portability_receipt(
            prev_hash=GENESIS,
            measured_at="2026-12-01T05:00:00Z",
            candidate_evaluator="python-reference",
            bundle=bundle(evidence),
            candidate_grade=grade_record_for(evidence),
            timing={"wall_ms": 12.5},
        )
        self.assertEqual(with_timing["timing_status"], TIMING_STATUS)
        self.assertEqual(with_timing["timing"]["wall_ms"], 12.5)
        without_timing = sign_portability_receipt(
            prev_hash=GENESIS,
            measured_at="2026-12-01T05:00:00Z",
            candidate_evaluator="python-reference",
            bundle=bundle(evidence),
            candidate_grade=grade_record_for(evidence),
        )
        self.assertNotIn("timing", without_timing)
        self.assertNotIn("timing_status", without_timing)

    def test_sign_refuses_bad_timing(self):
        evidence = verified_through("D1")
        for bad in ({"wall_ms": -1}, {"wall_ms": "fast"}, {}, {"wall_ms": 1, "extra": 2}):
            with self.assertRaisesRegex(ValueError, "timing"):
                sign_portability_receipt(
                    prev_hash=GENESIS,
                    measured_at="2026-12-01T05:00:00Z",
                    candidate_evaluator="python-reference",
                    bundle=bundle(evidence),
                    candidate_grade=grade_record_for(evidence),
                    timing=bad,
                )

    def test_sign_chains_on_previous_hash(self):
        evidence = verified_through("D1")
        first = sign_portability_receipt(
            prev_hash=GENESIS,
            measured_at="2026-12-01T05:00:00Z",
            candidate_evaluator="python-reference",
            bundle=bundle(evidence),
            candidate_grade=grade_record_for(evidence),
        )
        second = sign_portability_receipt(
            prev_hash=first["hash"],
            measured_at="2026-12-01T05:01:00Z",
            candidate_evaluator="python-reference",
            bundle=bundle(evidence),
            candidate_grade=grade_record_for(evidence),
        )
        self.assertEqual(second["prev_hash"], first["hash"])


class VerifyTests(unittest.TestCase):
    def receipts(self, count=2):
        evidence = verified_through("D2")
        receipts = []
        prev = GENESIS
        for i in range(count):
            receipts.append(
                sign_portability_receipt(
                    prev_hash=prev,
                    measured_at=f"2026-12-01T05:0{i}:00Z",
                    candidate_evaluator="python-reference",
                    bundle=bundle(evidence),
                    candidate_grade=grade_record_for(evidence),
                    timing={"wall_ms": 10.0 + i},
                )
            )
            prev = receipts[-1]["hash"]
        return receipts

    def test_verify_accepts_a_signed_chain(self):
        receipts = self.receipts()
        verify_receipts(receipts)

    def test_verify_refuses_tampered_record(self):
        receipts = self.receipts()
        receipts[0]["machine"]["cpu"] = "totally-different-cpu"
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            verify_receipts(receipts)

    def test_verify_refuses_broken_chain_link(self):
        receipts = self.receipts()
        receipts[1]["prev_hash"] = GENESIS
        with self.assertRaisesRegex(ValueError, "chain link broken"):
            verify_receipts(receipts)

    def test_verify_refuses_status_verdict_mismatch(self):
        receipts = self.receipts()
        receipts[0]["status"] = "FAIL"
        body = {k: v for k, v in receipts[0].items() if k != "hash"}
        receipts[0]["hash"] = canonical_sha256(body)
        receipts[1]["prev_hash"] = receipts[0]["hash"]
        with self.assertRaisesRegex(ValueError, "status must mirror"):
            verify_receipts(receipts)

    def test_verify_refuses_manufactured_pass(self):
        receipts = self.receipts()
        # Forged but structurally valid: a full honest D1 candidate grade
        # swapped into a receipt whose reference grade is D2. The recorded
        # verdict PASS can no longer be recomputed from the grades.
        receipts[0]["grade_parity"]["candidate_grade"] = grade_record_for(
            verified_through("D1")
        )
        body = {k: v for k, v in receipts[0].items() if k != "hash"}
        receipts[0]["hash"] = canonical_sha256(body)
        receipts[1]["prev_hash"] = receipts[0]["hash"]
        with self.assertRaisesRegex(ValueError, "compute to"):
            verify_receipts(receipts)

    def test_verify_refuses_unknown_keys(self):
        receipts = self.receipts()
        receipts[0]["speedup"] = 2.5
        with self.assertRaisesRegex(ValueError, "unknown keys"):
            verify_receipts(receipts)

    def test_verify_refuses_lone_timing(self):
        receipts = self.receipts()
        body = dict(receipts[0])
        body.pop("timing")
        body.pop("hash")
        lone = dict(receipts[0])
        lone.pop("timing")
        lone["hash"] = canonical_sha256(
            {k: v for k, v in lone.items() if k != "hash"}
        )
        receipts[1]["prev_hash"] = lone["hash"]
        with self.assertRaisesRegex(ValueError, "together"):
            verify_receipts([lone, receipts[1]])

    def test_verify_requires_list(self):
        with self.assertRaisesRegex(ValueError, "must be a list"):
            verify_receipts({"not": "a list"})


class StrictLoadTests(unittest.TestCase):
    def roundtrip_text(self, count=2):
        receipts = self.receipts(count)
        return "\n".join(json.dumps(r) for r in receipts)

    def receipts(self, count=2):
        evidence = verified_through("D2")
        receipts = []
        prev = GENESIS
        for i in range(count):
            receipts.append(
                sign_portability_receipt(
                    prev_hash=prev,
                    measured_at=f"2026-12-01T06:0{i}:00Z",
                    candidate_evaluator="python-reference",
                    bundle=bundle(evidence),
                    candidate_grade=grade_record_for(evidence),
                )
            )
            prev = receipts[-1]["hash"]
        return receipts

    def test_strict_load_roundtrip(self):
        text = self.roundtrip_text()
        receipts = strict_load_receipts(text)
        verify_receipts(receipts)

    def test_strict_load_refuses_duplicate_keys(self):
        text = '{"schema": "a", "schema": "b"}'
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            strict_load_receipts(text)

    def test_strict_load_refuses_nan(self):
        text = '{"wall_ms": NaN}'
        with self.assertRaisesRegex(ValueError, "non-finite JSON constant"):
            strict_load_receipts(text)

    def test_strict_load_refuses_infinity(self):
        text = '{"wall_ms": Infinity}'
        with self.assertRaisesRegex(ValueError, "non-finite JSON constant"):
            strict_load_receipts(text)

    def test_grade_keys_are_the_canonical_five(self):
        self.assertEqual(
            sorted(GRADE_KEYS),
            sorted(
                [
                    "achieved_level",
                    "satisfied_requirements",
                    "blocking_requirements",
                    "unverified_requirements",
                    "absent_requirements",
                ],
            ),
        )


if __name__ == "__main__":
    unittest.main()
