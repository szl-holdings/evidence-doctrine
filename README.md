# Evidence Doctrine

Status: **PUBLIC REFERENCE IMPLEMENTATION / NOT A CERTIFICATION**

<!-- szl:header v1 -->
<!-- Native identity: szl-brand@4309f6fce89179331b0b3ed8c99494e76c5be256; Orbit v2 icon. -->
<p>
  <a href="https://github.com/szl-holdings">
    <img src="https://raw.githubusercontent.com/szl-holdings/szl-brand/4309f6fce89179331b0b3ed8c99494e76c5be256/kit/logos/orbit-v2/suite/szl-icon-32.svg" alt="SZL Holdings — Orbit v2" width="32" height="32" />
  </a>
</p>

**Control before action. Evidence after.**

[Product](https://a-11-oy.com) · [Proof](https://a11oy.net) · [GitHub organization](https://github.com/szl-holdings)
<!-- /szl:header -->

This Apache-2.0 reference package defines Decision-SLSA (D-SLSA), a fail-closed
maturity model for evidence attached to governed decisions. It is designed to
make the difference between a recorded decision, a signed record, a replayable
record, and hardware-attested execution mechanically visible.

The standalone source is published at
<https://github.com/szl-holdings/evidence-doctrine>. The package remains mirrored
inside the SZL Holdings platform monorepo so both copies can be compared at an
exact source commit.

No D-SLSA DOI is currently authorized. The previously proposed concept DOI
`10.5281/zenodo.24239896` identifies the vsp-otel software record. The Ouroboros Thesis v21
record is `10.5281/zenodo.20490218`. Neither identifies a D-SLSA deposit. A future D-SLSA release requires a new Zenodo deposition and a newly minted
concept DOI.

## Scope and data boundary

The package defines D-SLSA for evidence attached to governed decisions. Clinical status is UNKNOWN; the excerpt does not state that it is not a clinical tool or define a PHI or patient-data boundary.

## Levels

| Level | Cumulative requirements |
|---|---|
| D0 | The supplied evidence does not satisfy D1. |
| D1 | Records identify decision inputs, the policy applied, and the output. |
| D2 | D1 plus a verified signature and verified tamper evidence. |
| D3 | D2 plus a verified third-party transparency log, byte-identical replay, and offline verification. |
| D4 | D3 plus verified hardware-attested execution, a formally specified policy, and a machine-checked denial. |

Levels are cumulative. An unverified or absent requirement stops advancement at
the preceding level. A signature by itself cannot imply D2, D3, or D4.

## Run

## What this is NOT

- It is a public reference implementation, not a certification.
- A signature by itself cannot imply D2, D3, or D4.
- Truthy values and marketing labels are not accepted as proof.
- No D-SLSA DOI is currently authorized; neither listed DOI identifies a D-SLSA deposit.
- Lambda uniqueness is not machine-checked; it is encoded as the open, gray Conjecture 1.

```text
pnpm --filter @szl-holdings/evidence-doctrine test
pnpm --filter @szl-holdings/evidence-doctrine typecheck
```

The TypeScript and Python references implement the same requirement names and
monotonic grading rule. They accept explicit `VERIFIED`, `UNVERIFIED`, and
`ABSENT` states; truthy values and marketing labels are not accepted as proof.
Every grading input is a bundle with a non-empty subject, a lowercase sha256
bundle digest, and a timezone-qualified evaluation timestamp. The outer bundle
must contain exactly `identity` and `evidence`; `identity` must contain exactly
`subject`, `bundle_sha256`, and `evaluated_at`. These are plain records with
enumerable string data properties only: extra, symbol-keyed, non-enumerable,
accessor-backed, or custom-prototype claims fail closed because they are outside
the canonical digest and could otherwise carry contradictory claims. The grader
copies the validated identity into its result so a D1-or-higher label cannot
become detached from the exact evidence bundle that was evaluated. Both
references recompute the digest over the canonical UTF-8 JSON subject,
timestamp, and evidence map; a stale or fabricated digest and an impossible
calendar timestamp fail closed.

The TypeScript evidence map is also a plain record (an ordinary or null-prototype
object). Every own key must be a known requirement with an enumerable property
yielding one of the three state strings. Empty or unknown keys, symbols, hidden
properties, and custom prototypes are rejected before any evidence getter is
read. Legitimate own getters are read once per call, preserving the evidence
snapshot contract; callable or object state values are rejected before
serialization. Both the digest helper and the grader enforce this boundary;
the grader hashes and evaluates the same captured primitive states. Valid
evidence maps retain the same canonical bytes and digests.

## Lambda case-study boundary

The included guard encodes Lambda uniqueness as **Conjecture 1**: open, gray,
and not machine-checked. It rejects a green, proved, or machine-checked
representation. Theorem U is conditional on its declared premises and does not
close Conjecture 1.

See [the draft specification](specs/DSLSA-v14.md) and the
[conservative self-assessment](docs/SZL_SELF_ASSESSMENT.md).

Estate on Hugging Face: models, datasets and Spaces are published under the [SZLHOLDINGS](https://huggingface.co/SZLHOLDINGS) org.

## License

Apache-2.0 — see [LICENSE](LICENSE).
