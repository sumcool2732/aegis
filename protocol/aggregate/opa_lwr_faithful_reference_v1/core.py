from __future__ import annotations

"""Algorithm-aligned OPALWR functional reference.

This module follows the *basic* OPALWR construction in OPA, Figure 2 / §7.2.1:

    ct_i = Encode(x_i) + PRG.Expand(sd_i) + H(dig_i)  (mod p)

with PRG.Expand(s) = floor((A^T s mod q) * p / q), Shamir sharing of
sd_i and dig_i, committee-side share aggregation, and server-side recovery.

It intentionally implements only the honest-message functional core.  It is NOT
an implementation of OPA's malicious-security-with-abort layer (§8), production
parameters, packed secret sharing, error correction, signatures, or the paper's
programmable-random-oracle proof model.

The default numeric values are *small functional values*, not OPA's stated
128-bit / lambda=2048 benchmark parameters.  The goal is faithful algorithmic
flow and a clean baseline on which RSharing/RMasking may later be implemented.
"""

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence
import base64
import hashlib
import json
import random
import secrets
import struct
import time

import numpy as np

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
except ImportError as exc:  # pragma: no cover
    raise RuntimeError("Install cryptography: pip install cryptography") from exc

# Small, prime, functional values.  These are deliberately NOT a security profile.
DEFAULT_Q = 2**61 - 1
DEFAULT_P = 2**31 - 1
DOMAIN_A = b"secureagg/opa-lwr-faithful-v1/A"
DOMAIN_H = b"secureagg/opa-lwr-faithful-v1/H"
DOMAIN_AUX = b"secureagg/opa-lwr-faithful-v1/aux"
OPA_PACKET_VERSION = 1
OPA_MATRIX_SEED_DIGEST_DOMAIN = b"OPA-CANONICAL-PACKET-MATRIX-SEED-V1|"
RECOVERY_MANIFEST_VERSION = 1
RECOVERY_PROFILE_DIGEST_DOMAIN = b"OPA-RECOVERY-CONFIRMATION-PROFILE-V1|"
RECOVERY_PACKET_DIGEST_SUMMARY_DOMAIN = b"OPA-RECOVERY-CONFIRMATION-PACKET-SUMMARY-V1|"
RECOVERY_SUBSET_COMMITMENT_DOMAIN = b"OPA-RECOVERY-CONFIRMATION-SUBSET-V1|"
RECOVERY_ROUND_CONTEXT_DIGEST_DOMAIN = b"OPA-RECOVERY-CONFIRMATION-ROUND-CONTEXT-V1|"
RECOVERY_AUX_CIPHERTEXT_DIGEST_DOMAIN = b"OPA-RECOVERY-CONFIRMATION-AUX-CIPHERTEXT-V1|"
RECOVERY_AUX_VIEW_DIGEST_DOMAIN = b"OPA-RECOVERY-CONFIRMATION-AUX-VIEW-V1|"
RECOVERY_FALLBACK_PACKET_DIGEST_DOMAIN = b"OPA-RECOVERY-CONFIRMATION-FALLBACK-PACKET-V1|"


class ProtocolAbort(RuntimeError):
    """Raised when the reference protocol cannot return an aggregate."""


POST_ADMISSION_OPA_AUX_INVALID = "POST_ADMISSION_OPA_AUX_INVALID"
SUPPORTED_AUXILIARY_VIOLATION_CATEGORIES = frozenset({
    "AUXILIARY_DECRYPTION_FAILED",
    "AUXILIARY_ENVELOPE_INVALID",
    "AUXILIARY_CLIENT_ID_MISMATCH",
    "AUXILIARY_ROUND_MISMATCH",
    "AUXILIARY_SEED_SHARE_DIMENSION_MISMATCH",
})


class AttributableAuxiliaryViolation(ProtocolAbort):
    """Post-Admission client auxiliary failure attributable to one bound packet.

    The Admission/packet-binding layer must have accepted the packet before a
    caller may use this exception as blacklist input.  The exception carries
    structured recovery evidence; it does not by itself update policy state.
    """

    reason_code = POST_ADMISSION_OPA_AUX_INVALID

    def __init__(
        self,
        message: str,
        *,
        category: str,
        transport_id: int,
        committee_id: int,
        expected_round_id: int,
        received_client_id: int | None = None,
        received_round_id: int | None = None,
        expected_seed_dimension: int | None = None,
        received_seed_dimension: int | None = None,
        failure_detail: str | None = None,
    ) -> None:
        if category not in SUPPORTED_AUXILIARY_VIOLATION_CATEGORIES:
            raise ValueError(f"unsupported auxiliary violation category: {category}")
        super().__init__(message)
        self.category = category
        self.transport_id = transport_id
        self.committee_id = committee_id
        self.expected_round_id = expected_round_id
        self.received_client_id = received_client_id
        self.received_round_id = received_round_id
        self.expected_seed_dimension = expected_seed_dimension
        self.received_seed_dimension = received_seed_dimension
        self.failure_detail = failure_detail

    def evidence_fields(self) -> dict[str, Any]:
        fields: dict[str, Any] = {
            "violation_category": self.category,
            "committee_id": self.committee_id,
            "expected_client_id": self.transport_id,
            "expected_round_id": self.expected_round_id,
        }
        if self.received_client_id is not None:
            fields["received_aux_client_id"] = self.received_client_id
        if self.received_round_id is not None:
            fields["received_aux_iteration"] = self.received_round_id
        if self.expected_seed_dimension is not None:
            fields["expected_seed_dimension"] = self.expected_seed_dimension
        if self.received_seed_dimension is not None:
            fields["received_seed_dimension"] = self.received_seed_dimension
        if self.failure_detail is not None:
            fields["failure_detail"] = self.failure_detail
        return fields


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _rng_below(rng: random.Random | None, q: int) -> int:
    return secrets.randbelow(q) if rng is None else rng.randrange(q)


def _rng_bytes(rng: random.Random | None, n: int) -> bytes:
    return secrets.token_bytes(n) if rng is None else bytes(rng.getrandbits(8) for _ in range(n))


def _shake_ints(domain: bytes, material: bytes, count: int, modulus: int) -> list[int]:
    data = hashlib.shake_256(domain + material).digest(8 * count)
    return [int.from_bytes(data[8 * i:8 * (i + 1)], "big") % modulus for i in range(count)]


def _inv(x: int, q: int) -> int:
    return pow(x % q, -1, q)


@dataclass(frozen=True)
class OPAReferenceParameters:
    """Basic OPALWR parameters.

    ``statistical_security_bits`` is kappa_s in the paper.  The construction
    uses slack = 2^kappa_s and Delta = n * slack exactly as Figure 2's
    correctness derivation.
    """

    selected_clients: int = 5  # n
    committee_size: int = 5  # m
    reconstruction_threshold: int = 3  # r
    seed_dimension: int = 8  # lambda (small functional profile only)
    vector_length: int = 16  # L
    input_max: int = 16  # base reference accepts 0 <= x <= input_max
    statistical_security_bits: int = 16  # kappa_s
    q: int = DEFAULT_Q
    p: int = DEFAULT_P
    rsa_bits: int = 2048

    @property
    def slack(self) -> int:
        return 1 << self.statistical_security_bits

    @property
    def delta(self) -> int:
        return self.selected_clients * self.slack

    def validate(self) -> None:
        if self.selected_clients < 1:
            raise ValueError("selected_clients must be positive")
        if not (1 <= self.reconstruction_threshold <= self.committee_size):
            raise ValueError("reconstruction_threshold must satisfy 1 <= r <= m")
        if self.seed_dimension < 1 or self.vector_length < 1:
            raise ValueError("seed_dimension and vector_length must be positive")
        if self.input_max < 0:
            raise ValueError("input_max must be non-negative")
        if not (0 < self.p < self.q):
            raise ValueError("OPALWR requires 0 < p < q")
        if self.rsa_bits < 2048:
            raise ValueError("reference RSA-OAEP transport requires >=2048-bit keys")
        # Paper §7.2.1 correctness condition, instantiated for a nonnegative
        # bounded reference input domain: sum_i x_i < (p - Delta) / Delta.
        if self.selected_clients * self.input_max >= (self.p - self.delta) // self.delta:
            raise ValueError(
                "paper no-wrap correctness condition fails: reduce input_max/n or increase p"
            )

    def public_profile(self) -> dict[str, int | str]:
        return {
            "scheme": "opa-lwr-faithful-reference-v1",
            "mode": "basic-figure-2-functional-profile",
            "selected_clients_n": self.selected_clients,
            "committee_size_m": self.committee_size,
            "reconstruction_threshold_r": self.reconstruction_threshold,
            "seed_dimension_lambda": self.seed_dimension,
            "vector_length_L": self.vector_length,
            "input_domain": "nonnegative integers [0,input_max]",
            "input_max": self.input_max,
            "kappa_s": self.statistical_security_bits,
            "slack_2^kappa_s": self.slack,
            "delta_n_times_slack": self.delta,
            "q": self.q,
            "p": self.p,
        }


@dataclass(frozen=True)
class RoundContext:
    iteration: int
    model_hash: str = "model-placeholder"

    def canonical(self) -> dict[str, Any]:
        return {"iteration": self.iteration, "model_hash": self.model_hash}


@dataclass
class CommitteeKeyPair:
    committee_id: int
    private_key: Any

    @property
    def public_key(self) -> Any:
        return self.private_key.public_key()


@dataclass
class Submission:
    client_id: int
    ciphertext: Sequence[int]
    encrypted_aux: dict[int, bytes]


@dataclass
class CommitteeResponse:
    committee_id: int
    aggregate_seed_share: list[int]
    dig_share_by_client: dict[int, int]
    client_set: list[int]
    subset_commitment: str | None = None
    auxiliary_view_digest: str | None = None
    round_context_digest: str | None = None


@dataclass(frozen=True)
class RecoverySubsetManifestV1:
    """Canonical, identity-free description of one OPA recovery subset."""

    version: int
    round_context: dict[str, Any]
    opa_profile_digest: str
    committee_ids: tuple[int, ...]
    ordered_transport_ids: tuple[int, ...]
    opa_packet_digest_summary: str

    def canonical(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "round_context": dict(self.round_context),
            "opa_profile_digest": self.opa_profile_digest,
            "committee_ids": list(self.committee_ids),
            "ordered_transport_ids": list(self.ordered_transport_ids),
            "opa_packet_digest_summary": self.opa_packet_digest_summary,
        }


@dataclass
class RoundResult:
    accepted_client_ids: list[int]
    aggregate: list[int]
    expected_aggregate: list[int] | None
    exact_match: bool | None
    timings_ms: dict[str, float]
    confirmation_metrics: dict[str, float | int] = field(default_factory=dict)


@dataclass
class Environment:
    params: OPAReferenceParameters
    matrix_seed: bytes
    committee_keys: dict[int, CommitteeKeyPair]
    # A is fixed by the persisted environment seed and parameters.  This is
    # runtime-only material; it is not part of the public environment format.
    public_matrix_t: tuple[tuple[int, ...], ...] | None = field(
        default=None, repr=False, compare=False,
    )


def _canonical_packet_decimal(value: int, *, label: str, upper_bound: int | None = None) -> str:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{label} must be a non-negative integer")
    if upper_bound is not None and value >= upper_bound:
        raise ValueError(f"{label} must be less than {upper_bound}")
    return str(value)


def _canonical_opa_profile(params: OPAReferenceParameters) -> dict[str, int | str]:
    """Return the JSON-safe public profile used by CanonicalOpaPacketV1.

    Values which can exceed JavaScript's safe-integer range are decimal strings.
    Structural counts remain JSON integers.
    """

    return {
        "scheme": "opa-lwr-faithful-reference-v1",
        "mode": "basic-figure-2-functional-profile",
        "selected_clients_n": params.selected_clients,
        "committee_size_m": params.committee_size,
        "reconstruction_threshold_r": params.reconstruction_threshold,
        "seed_dimension_lambda": params.seed_dimension,
        "vector_length_L": params.vector_length,
        "input_domain": "nonnegative integers [0,input_max]",
        "input_max": params.input_max,
        "kappa_s": params.statistical_security_bits,
        "slack_2^kappa_s": str(params.slack),
        "delta_n_times_slack": str(params.delta),
        "q": str(params.q),
        "p": str(params.p),
    }


def _canonical_sha256(domain: bytes, value: Any) -> str:
    return hashlib.sha256(domain + canonical_json(value)).hexdigest()


def recovery_opa_profile_digest(params: OPAReferenceParameters) -> str:
    return _canonical_sha256(RECOVERY_PROFILE_DIGEST_DOMAIN, _canonical_opa_profile(params))


def recovery_round_context_digest(context: RoundContext) -> str:
    return _canonical_sha256(RECOVERY_ROUND_CONTEXT_DIGEST_DOMAIN, context.canonical())


def _normalize_opa_packet_digest(value: object, *, transport_id: int) -> str:
    digest = str(value)
    if not digest or not digest.isascii() or len(digest) > 96:
        raise ValueError(f"OPA packet digest for transport_id={transport_id} is invalid")
    if not digest.isdigit() or (len(digest) > 1 and digest.startswith("0")):
        raise ValueError(
            f"OPA packet digest for transport_id={transport_id} must be a canonical decimal string"
        )
    return digest


def fallback_opa_packet_digest(submission: Submission, *, transport_id: int) -> str:
    """Bind a baseline-only Submission when no Admission digest exists.

    Admission-integrated callers must pass the server-reconstructed
    ``opa_packet_digest``.  This fallback keeps the standalone faithful OPA
    baseline and its benchmarks on the same recovery-confirmation path without
    claiming a Groth16 binding.
    """

    material = {
        "transport_id": transport_id,
        "ciphertext": [str(value) for value in submission.ciphertext],
        "encrypted_aux": [
            {
                "committee_id": committee_id,
                "ciphertext_digest": hashlib.sha256(
                    RECOVERY_AUX_CIPHERTEXT_DIGEST_DOMAIN
                    + submission.encrypted_aux[committee_id]
                ).hexdigest(),
            }
            for committee_id in sorted(submission.encrypted_aux)
        ],
    }
    return str(int.from_bytes(
        hashlib.sha256(
            RECOVERY_FALLBACK_PACKET_DIGEST_DOMAIN + canonical_json(material)
        ).digest(),
        "big",
    ))


def build_recovery_subset_manifest(
    env: Environment,
    *,
    context: RoundContext,
    ordered_transport_ids: Sequence[int],
    opa_packet_digests: Mapping[int, str],
) -> RecoverySubsetManifestV1:
    env.params.validate()
    ordered = tuple(ordered_transport_ids)
    if not ordered:
        raise ProtocolAbort("empty recovery subset")
    if list(ordered) != sorted(ordered) or len(set(ordered)) != len(ordered):
        raise ProtocolAbort("recovery transport ids must be unique and strictly ordered")
    if any(
        isinstance(transport_id, bool)
        or not isinstance(transport_id, int)
        or not (1 <= transport_id <= 0xFFFFFFFF)
        for transport_id in ordered
    ):
        raise ProtocolAbort("recovery transport id is outside the canonical range")
    if set(opa_packet_digests) != set(ordered):
        raise ProtocolAbort("OPA packet digest set does not match recovery transport ids")

    digest_entries = [
        {
            "transport_id": transport_id,
            "opa_packet_digest": _normalize_opa_packet_digest(
                opa_packet_digests[transport_id], transport_id=transport_id,
            ),
        }
        for transport_id in ordered
    ]
    digest_summary = _canonical_sha256(
        RECOVERY_PACKET_DIGEST_SUMMARY_DOMAIN,
        digest_entries,
    )
    return RecoverySubsetManifestV1(
        version=RECOVERY_MANIFEST_VERSION,
        round_context=context.canonical(),
        opa_profile_digest=recovery_opa_profile_digest(env.params),
        committee_ids=tuple(sorted(env.committee_keys)),
        ordered_transport_ids=ordered,
        opa_packet_digest_summary=digest_summary,
    )


def recovery_subset_commitment(manifest: RecoverySubsetManifestV1) -> str:
    if manifest.version != RECOVERY_MANIFEST_VERSION:
        raise ProtocolAbort("unsupported recovery subset manifest version")
    return _canonical_sha256(RECOVERY_SUBSET_COMMITMENT_DOMAIN, manifest.canonical())


def committee_auxiliary_view_digest(
    *,
    committee_id: int,
    submissions: Mapping[int, Submission],
    ordered_transport_ids: Sequence[int],
    subset_commitment: str,
) -> str:
    entries = []
    for transport_id in ordered_transport_ids:
        try:
            ciphertext = submissions[transport_id].encrypted_aux[committee_id]
        except KeyError as error:
            raise ProtocolAbort("committee auxiliary view is missing a recovery entry") from error
        entries.append({
            "transport_id": transport_id,
            "auxiliary_ciphertext_digest": hashlib.sha256(
                RECOVERY_AUX_CIPHERTEXT_DIGEST_DOMAIN + ciphertext
            ).hexdigest(),
        })
    material = {
        "version": RECOVERY_MANIFEST_VERSION,
        "committee_id": committee_id,
        "subset_commitment": subset_commitment,
        "auxiliary_entries": entries,
    }
    return _canonical_sha256(RECOVERY_AUX_VIEW_DIGEST_DOMAIN, material)


def canonical_opa_packet_header(
    env: Environment,
    submission: Submission,
    *,
    transport_id: int,
    schedule_id: str,
    context: RoundContext,
) -> dict[str, Any]:
    """Return CanonicalOpaPacketV1 metadata excluding ciphertext coordinates.

    ``transport_id`` is an opaque, per-round routing identifier.  It occupies
    the legacy ``Submission.client_id`` slot internally, but it must never be a
    registered-client identity.  The canonical packet deliberately contains no
    ``client_id`` key and no client secret, raw update, seed, digest, or Shamir
    randomness.
    """

    env.params.validate()
    if isinstance(transport_id, bool) or not isinstance(transport_id, int) or not (1 <= transport_id <= 0xFFFFFFFF):
        raise ValueError("transport_id must be an integer in [1, 2^32-1]")
    if submission.client_id != transport_id:
        raise ValueError("transport_id must match the Submission internal routing id")
    if not isinstance(schedule_id, str) or not schedule_id or len(schedule_id) > 128 or not schedule_id.isascii():
        raise ValueError("schedule_id must be non-empty ASCII with at most 128 characters")
    if any(not (character.isalnum() or character in "._:-") for character in schedule_id):
        raise ValueError("schedule_id contains unsupported characters")
    if isinstance(context.iteration, bool) or not isinstance(context.iteration, int) or not (1 <= context.iteration <= 0xFFFFFFFF):
        raise ValueError("round iteration must be an integer in [1, 2^32-1]")
    model_hash = str(context.model_hash)
    if not model_hash.isdigit() or (len(model_hash) > 1 and model_hash.startswith("0")):
        raise ValueError("model_hash must be a canonical non-negative decimal string")

    committee_ids = sorted(env.committee_keys)
    if len(committee_ids) != env.params.committee_size:
        raise ValueError("environment committee set does not match committee_size")
    if any(isinstance(j, bool) or not isinstance(j, int) or not (1 <= j <= 0xFFFFFFFF) for j in committee_ids):
        raise ValueError("committee ids must be integers in [1, 2^32-1]")
    if set(submission.encrypted_aux) != set(committee_ids):
        raise ValueError("Submission must contain exactly one encrypted auxiliary per committee")
    if len(submission.ciphertext) != env.params.vector_length:
        raise ValueError("Submission ciphertext length must equal vector_length_L")

    encrypted_aux: list[dict[str, int | str]] = []
    for committee_id in committee_ids:
        blob = submission.encrypted_aux[committee_id]
        if not isinstance(blob, bytes) or not blob:
            raise ValueError(f"encrypted_aux[{committee_id}] must be non-empty bytes")
        encrypted_aux.append({
            "committee_id": committee_id,
            "ciphertext_b64": base64.b64encode(blob).decode("ascii"),
        })

    return {
        "packet_version": OPA_PACKET_VERSION,
        "transport_id": transport_id,
        "round_context": {
            "schedule_id": schedule_id,
            "round_id": context.iteration,
            "model_hash": model_hash,
            "matrix_seed_digest": hashlib.sha256(OPA_MATRIX_SEED_DIGEST_DOMAIN + env.matrix_seed).hexdigest(),
        },
        "opa_profile": _canonical_opa_profile(env.params),
        "committee_ids": committee_ids,
        "encrypted_aux": encrypted_aux,
    }


def canonical_opa_packet(
    env: Environment,
    submission: Submission,
    *,
    transport_id: int,
    schedule_id: str,
    context: RoundContext,
) -> dict[str, Any]:
    """Project a real Submission into the decimal CanonicalOpaPacketV1 form."""

    packet = canonical_opa_packet_header(
        env,
        submission,
        transport_id=transport_id,
        schedule_id=schedule_id,
        context=context,
    )
    packet["ciphertext"] = [
        _canonical_packet_decimal(int(value), label=f"ciphertext[{index}]", upper_bound=env.params.p)
        for index, value in enumerate(submission.ciphertext)
    ]
    return packet


def _require_exact_packet_keys(value: object, expected: set[str], *, label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != expected:
        raise ValueError(f"{label} has unsupported or missing fields")
    return value


def _parse_packet_decimal(value: object, *, label: str, upper_bound: int) -> int:
    if not isinstance(value, str) or not value.isdigit() or (len(value) > 1 and value.startswith("0")):
        raise ValueError(f"{label} must be a canonical non-negative decimal string")
    integer = int(value)
    if integer >= upper_bound:
        raise ValueError(f"{label} must be less than {upper_bound}")
    return integer


def _record_validation_timing(
    validation_timings_ms: dict[str, float] | None,
    label: str,
    started_ns: int,
) -> None:
    if validation_timings_ms is not None:
        validation_timings_ms[label] = validation_timings_ms.get(label, 0.0) + (
            time.perf_counter_ns() - started_ns
        ) / 1_000_000.0


def _submission_from_opa_packet_header(
    env: Environment,
    packet_header: Mapping[str, Any],
    ciphertext: Sequence[int],
    *,
    schedule_id: str,
    context: RoundContext,
    validation_timings_ms: dict[str, float] | None,
) -> Submission:
    header_started_ns = time.perf_counter_ns() if validation_timings_ms is not None else 0
    payload = _require_exact_packet_keys(packet_header, {
        "packet_version", "transport_id", "round_context", "opa_profile",
        "committee_ids", "encrypted_aux",
    }, label="OPA packet header")
    if payload["packet_version"] != OPA_PACKET_VERSION:
        raise ValueError("unsupported OPA packet_version")
    transport_id = payload["transport_id"]
    if isinstance(transport_id, bool) or not isinstance(transport_id, int) or not (1 <= transport_id <= 0xFFFFFFFF):
        raise ValueError("transport_id must be an integer in [1, 2^32-1]")

    round_material = _require_exact_packet_keys(payload["round_context"], {
        "schedule_id", "round_id", "model_hash", "matrix_seed_digest",
    }, label="round_context")
    expected_round_material = {
        "schedule_id": schedule_id,
        "round_id": context.iteration,
        "model_hash": str(context.model_hash),
        "matrix_seed_digest": hashlib.sha256(OPA_MATRIX_SEED_DIGEST_DOMAIN + env.matrix_seed).hexdigest(),
    }
    if round_material != expected_round_material:
        raise ValueError("OPA packet round_context does not match the local environment")
    if payload["opa_profile"] != _canonical_opa_profile(env.params):
        raise ValueError("OPA packet profile does not match the local environment")

    committee_ids = sorted(env.committee_keys)
    if payload["committee_ids"] != committee_ids:
        raise ValueError("OPA packet committee_ids do not match the local environment")
    if len(ciphertext) != env.params.vector_length:
        raise ValueError("OPA packet ciphertext length mismatch")
    _record_validation_timing(validation_timings_ms, "packet_core_header_validation_ms", header_started_ns)

    auxiliary_started_ns = time.perf_counter_ns() if validation_timings_ms is not None else 0
    aux_payload = payload["encrypted_aux"]
    if not isinstance(aux_payload, list) or len(aux_payload) != len(committee_ids):
        raise ValueError("OPA packet encrypted_aux length mismatch")
    encrypted_aux: dict[int, bytes] = {}
    for index, committee_id in enumerate(committee_ids):
        entry = _require_exact_packet_keys(aux_payload[index], {"committee_id", "ciphertext_b64"}, label=f"encrypted_aux[{index}]")
        if entry["committee_id"] != committee_id:
            raise ValueError("OPA packet encrypted_aux order does not match committee_ids")
        encoded = entry["ciphertext_b64"]
        if not isinstance(encoded, str) or not encoded:
            raise ValueError(f"encrypted_aux[{index}].ciphertext_b64 must be non-empty Base64")
        try:
            blob = base64.b64decode(encoded, validate=True)
        except Exception as exc:
            raise ValueError(f"encrypted_aux[{index}].ciphertext_b64 is invalid") from exc
        if not blob or base64.b64encode(blob).decode("ascii") != encoded:
            raise ValueError(f"encrypted_aux[{index}].ciphertext_b64 is not canonical padded Base64")
        expected_length = env.committee_keys[committee_id].public_key.key_size // 8
        if len(blob) != expected_length:
            raise ValueError(f"encrypted_aux[{index}] RSA ciphertext length mismatch")
        encrypted_aux[committee_id] = blob
    _record_validation_timing(validation_timings_ms, "packet_auxiliary_validation_ms", auxiliary_started_ns)
    return Submission(client_id=transport_id, ciphertext=ciphertext, encrypted_aux=encrypted_aux)


def opa_packet_to_submission(
    env: Environment,
    packet: Mapping[str, Any],
    *,
    schedule_id: str,
    context: RoundContext,
    verify_canonical_rebuild: bool = True,
    cache_ciphertext_array: bool = True,
    validation_timings_ms: dict[str, float] | None = None,
) -> Submission:
    """Validate a received CanonicalOpaPacketV1 against local OPA state.

    The returned Submission contains exactly the ciphertext and RSA-OAEP bytes
    carried by the packet.  This adapter never calls ``client_encrypt`` or
    re-encrypts auxiliary shares.
    """

    payload = _require_exact_packet_keys(packet, {
        "packet_version", "transport_id", "round_context", "opa_profile",
        "committee_ids", "ciphertext", "encrypted_aux",
    }, label="OPA packet")
    ciphertext_payload = payload["ciphertext"]
    if not isinstance(ciphertext_payload, list) or len(ciphertext_payload) != env.params.vector_length:
        raise ValueError("OPA packet ciphertext length mismatch")

    ciphertext_started_ns = time.perf_counter_ns() if validation_timings_ms is not None else 0
    # Decode the canonical decimal transport exactly once.  Keeping the
    # validated coordinates in their aggregation dtype avoids the later
    # list-to-int64 conversion for every accepted upload.  Preserve the
    # generic reference behavior for profiles outside the int64 domain.
    parsed_coordinates = (
        _parse_packet_decimal(
            value,
            label=f"ciphertext[{index}]",
            upper_bound=env.params.p,
        )
        for index, value in enumerate(ciphertext_payload)
    )
    if cache_ciphertext_array and env.params.p <= np.iinfo(np.int64).max:
        ciphertext: Sequence[int] = np.fromiter(
            parsed_coordinates,
            dtype=np.int64,
            count=env.params.vector_length,
        )
    else:
        ciphertext = list(parsed_coordinates)
    _record_validation_timing(validation_timings_ms, "packet_ciphertext_decimal_decode_ms", ciphertext_started_ns)
    header = {key: payload[key] for key in (
        "packet_version", "transport_id", "round_context", "opa_profile", "committee_ids", "encrypted_aux",
    )}
    submission = _submission_from_opa_packet_header(
        env, header, ciphertext, schedule_id=schedule_id, context=context,
        validation_timings_ms=validation_timings_ms,
    )
    if verify_canonical_rebuild:
        rebuild_started_ns = time.perf_counter_ns() if validation_timings_ms is not None else 0
        rebuilt = canonical_opa_packet(
            env,
            submission,
            transport_id=submission.client_id,
            schedule_id=schedule_id,
            context=context,
        )
        if canonical_json(rebuilt) != canonical_json(payload):
            raise ValueError("OPA packet is not the canonical encoding of the recovered Submission")
        _record_validation_timing(validation_timings_ms, "packet_canonical_rebuild_ms", rebuild_started_ns)
    return submission


def opa_binary_packet_to_submission(
    env: Environment,
    packet_header: Mapping[str, Any],
    ciphertext: np.ndarray,
    *,
    schedule_id: str,
    context: RoundContext,
    validation_timings_ms: dict[str, float] | None = None,
) -> Submission:
    """Validate uint32 ciphertext transport without decimal reconstruction."""

    binary_started_ns = time.perf_counter_ns() if validation_timings_ms is not None else 0
    if not isinstance(ciphertext, np.ndarray) or ciphertext.dtype.kind != "u" or ciphertext.dtype.itemsize != 4:
        raise ValueError("binary OPA ciphertext must be a uint32 array")
    if ciphertext.ndim != 1 or ciphertext.size != env.params.vector_length:
        raise ValueError("binary OPA ciphertext length mismatch")
    if bool(np.any(ciphertext >= env.params.p)):
        raise ValueError("binary OPA ciphertext coordinate exceeds p")
    _record_validation_timing(validation_timings_ms, "packet_binary_uint32_validation_ms", binary_started_ns)
    return _submission_from_opa_packet_header(
        env, packet_header, ciphertext, schedule_id=schedule_id, context=context,
        validation_timings_ms=validation_timings_ms,
    )


def create_environment(params: OPAReferenceParameters, *, rng: random.Random | None = None) -> Environment:
    params.validate()
    matrix_seed = _rng_bytes(rng, 32)
    keys: dict[int, CommitteeKeyPair] = {}
    for j in range(1, params.committee_size + 1):
        keys[j] = CommitteeKeyPair(j, rsa.generate_private_key(public_exponent=65537, key_size=params.rsa_bits))
    return Environment(params=params, matrix_seed=matrix_seed, committee_keys=keys)


def derive_public_matrix(env: Environment) -> tuple[tuple[int, ...], ...]:
    """Return A^T as L rows each with lambda public coefficients.

    Figure 2 uses one public A across the aggregation.  The paper notes that a
    model/iteration hash can optionally be folded into A as an active-server
    mitigation; that extension is intentionally not enabled in this basic core.
    """
    cached = env.public_matrix_t
    if cached is not None:
        return cached
    p = env.params
    values = _shake_ints(DOMAIN_A, env.matrix_seed, p.vector_length * p.seed_dimension, p.q)
    cached = tuple(
        tuple(values[i * p.seed_dimension:(i + 1) * p.seed_dimension])
        for i in range(p.vector_length)
    )
    env.public_matrix_t = cached
    return cached


def _dot_mod(a: Sequence[int], b: Sequence[int], q: int) -> int:
    if len(a) != len(b):
        raise ValueError("dot-product length mismatch")
    return sum(x * y for x, y in zip(a, b)) % q


def prg_expand(matrix_t: Sequence[Sequence[int]], seed: Sequence[int], *, q: int, p: int) -> list[int]:
    """OPA Construction 1: floor((A^T s mod q) * p / q)."""
    return [(_dot_mod(row, seed, q) * p) // q for row in matrix_t]


def secondary_mask(dig: int, *, iteration: int, vector_length: int, p: int) -> list[int]:
    """Functional SHAKE instantiation of Figure 2's H(dig, iteration)."""
    material = struct.pack(">IQ", iteration, dig)
    return _shake_ints(DOMAIN_H, material, vector_length, p)


def encode_input(x: Sequence[int], *, params: OPAReferenceParameters, rng: random.Random | None) -> tuple[list[int], list[int]]:
    """Figure 2/§7.2.1: Encode(x_i) = Delta*x_i + r_i + 1."""
    if len(x) != params.vector_length:
        raise ValueError("input vector length mismatch")
    encoded: list[int] = []
    noise: list[int] = []
    for value in x:
        if not (0 <= value <= params.input_max):
            raise ValueError("base faithful reference requires 0 <= x <= input_max")
        r = _rng_below(rng, params.slack)
        encoded.append(params.delta * value + r + 1)
        noise.append(r)
    return encoded, noise


def decode_sum(residual: Sequence[int], *, params: OPAReferenceParameters) -> list[int]:
    """Figure 2: Decode(X) = ceil(X / Delta) - 1."""
    return [((value + params.delta - 1) // params.delta) - 1 for value in residual]


def shamir_share(secret: int, *, m: int, r: int, q: int, rng: random.Random | None) -> dict[int, int]:
    coeffs = [secret % q] + [_rng_below(rng, q) for _ in range(r - 1)]
    result: dict[int, int] = {}
    for point in range(1, m + 1):
        value = 0
        for coefficient in reversed(coeffs):
            value = (value * point + coefficient) % q
        result[point] = value
    return result


def shamir_share_vector(secret: Sequence[int], *, m: int, r: int, q: int, rng: random.Random | None) -> dict[int, list[int]]:
    out = {j: [] for j in range(1, m + 1)}
    for value in secret:
        shares = shamir_share(value, m=m, r=r, q=q, rng=rng)
        for j in out:
            out[j].append(shares[j])
    return out


def shamir_reconstruct(shares: Mapping[int, int], *, r: int, q: int) -> int:
    if len(shares) < r:
        raise ProtocolAbort("insufficient shares for reconstruction")
    selected = sorted(shares)[:r]
    total = 0
    for xi in selected:
        num = den = 1
        for xj in selected:
            if xj == xi:
                continue
            num = (num * (-xj)) % q
            den = (den * (xi - xj)) % q
        total = (total + shares[xi] * num * _inv(den, q)) % q
    return total


def shamir_reconstruct_vector(shares: Mapping[int, Sequence[int]], *, r: int, q: int) -> list[int]:
    if len(shares) < r:
        raise ProtocolAbort("insufficient aggregate seed shares")
    selected = sorted(shares)[:r]
    length = len(shares[selected[0]])
    if any(len(shares[j]) != length for j in selected):
        raise ProtocolAbort("aggregate-share vector lengths differ")
    return [shamir_reconstruct({j: int(shares[j][i]) for j in selected}, r=r, q=q) for i in range(length)]


def _pack_aux(*, client_id: int, iteration: int, seed_share: Sequence[int], dig_share: int) -> bytes:
    if len(seed_share) > 255:
        raise ValueError("seed share too long for compact functional envelope")
    return (
        struct.pack(">BII B", 1, client_id, iteration, len(seed_share))
        + b"".join(struct.pack(">Q", int(x)) for x in seed_share)
        + struct.pack(">Q", int(dig_share))
    )


def _unpack_aux(blob: bytes) -> tuple[int, int, list[int], int]:
    header_size = struct.calcsize(">BII B")
    if len(blob) < header_size + 8:
        raise ProtocolAbort("malformed auxiliary envelope")
    version, client_id, iteration, length = struct.unpack(">BII B", blob[:header_size])
    if version != 1:
        raise ProtocolAbort("unsupported auxiliary envelope version")
    expected = header_size + length * 8 + 8
    if len(blob) != expected:
        raise ProtocolAbort("auxiliary envelope length mismatch")
    seed = [struct.unpack(">Q", blob[header_size + 8*i:header_size + 8*(i+1)])[0] for i in range(length)]
    dig = struct.unpack(">Q", blob[-8:])[0]
    return client_id, iteration, seed, dig


def encrypt_aux(public_key: Any, *, client_id: int, iteration: int, seed_share: Sequence[int], dig_share: int) -> bytes:
    plain = _pack_aux(client_id=client_id, iteration=iteration, seed_share=seed_share, dig_share=dig_share)
    return public_key.encrypt(
        plain,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=DOMAIN_AUX),
    )


def decrypt_aux(private_key: Any, ciphertext: bytes) -> tuple[int, int, list[int], int]:
    try:
        plain = private_key.decrypt(
            ciphertext,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=DOMAIN_AUX),
        )
    except Exception as exc:
        raise ProtocolAbort("committee failed to decrypt auxiliary ciphertext") from exc
    return _unpack_aux(plain)


def client_encrypt(env: Environment, *, client_id: int, x: Sequence[int], context: RoundContext, rng: random.Random | None) -> Submission:
    p = env.params
    matrix_t = derive_public_matrix(env)
    sd = [_rng_below(rng, p.q) for _ in range(p.seed_dimension)]
    dig = _rng_below(rng, p.q)
    encoded, _ = encode_input(x, params=p, rng=rng)
    primary = prg_expand(matrix_t, sd, q=p.q, p=p.p)
    secondary = secondary_mask(dig, iteration=context.iteration, vector_length=p.vector_length, p=p.p)
    ct = [(encoded[i] + primary[i] + secondary[i]) % p.p for i in range(p.vector_length)]

    sd_shares = shamir_share_vector(sd, m=p.committee_size, r=p.reconstruction_threshold, q=p.q, rng=rng)
    dig_shares = shamir_share(dig, m=p.committee_size, r=p.reconstruction_threshold, q=p.q, rng=rng)
    encrypted = {
        j: encrypt_aux(env.committee_keys[j].public_key, client_id=client_id, iteration=context.iteration,
                       seed_share=sd_shares[j], dig_share=dig_shares[j])
        for j in env.committee_keys
    }
    return Submission(client_id=client_id, ciphertext=ct, encrypted_aux=encrypted)


def committee_combine(
    env: Environment,
    *,
    committee_id: int,
    submissions: Mapping[int, Submission],
    client_set: Sequence[int],
    context: RoundContext,
    recovery_manifest: RecoverySubsetManifestV1 | None = None,
    confirmation_timings_ms: dict[str, float] | None = None,
) -> CommitteeResponse:
    p = env.params
    subset_commitment: str | None = None
    auxiliary_view_digest: str | None = None
    round_context_digest: str | None = None
    if recovery_manifest is not None:
        confirmation_started = time.perf_counter()
        expected_ids = list(recovery_manifest.ordered_transport_ids)
        if list(client_set) != expected_ids:
            raise ProtocolAbort("committee recovery subset does not match manifest")
        if recovery_manifest.round_context != context.canonical():
            raise ProtocolAbort("committee recovery round context does not match manifest")
        if recovery_manifest.opa_profile_digest != recovery_opa_profile_digest(p):
            raise ProtocolAbort("committee recovery OPA profile does not match manifest")
        if list(recovery_manifest.committee_ids) != sorted(env.committee_keys):
            raise ProtocolAbort("committee set does not match recovery manifest")
        if committee_id not in recovery_manifest.committee_ids:
            raise ProtocolAbort("committee is not present in recovery manifest")
        subset_commitment = recovery_subset_commitment(recovery_manifest)
        auxiliary_view_digest = committee_auxiliary_view_digest(
            committee_id=committee_id,
            submissions=submissions,
            ordered_transport_ids=expected_ids,
            subset_commitment=subset_commitment,
        )
        round_context_digest = recovery_round_context_digest(context)
        if confirmation_timings_ms is not None:
            elapsed = (time.perf_counter() - confirmation_started) * 1000.0
            confirmation_timings_ms["committee_digest_check"] = (
                confirmation_timings_ms.get("committee_digest_check", 0.0) + elapsed
            )

    seed_sum = [0] * p.seed_dimension
    dig_by_client: dict[int, int] = {}
    private_key = env.committee_keys[committee_id].private_key
    for client_id in client_set:
        try:
            received_id, received_iteration, seed_share, dig_share = decrypt_aux(
                private_key, submissions[client_id].encrypted_aux[committee_id]
            )
        except ProtocolAbort as error:
            detail = str(error)
            category = (
                "AUXILIARY_DECRYPTION_FAILED"
                if detail == "committee failed to decrypt auxiliary ciphertext"
                else "AUXILIARY_ENVELOPE_INVALID"
            )
            raise AttributableAuxiliaryViolation(
                f"committee rejects client-bound auxiliary material: {detail}",
                category=category,
                transport_id=client_id,
                committee_id=committee_id,
                expected_round_id=context.iteration,
                failure_detail=detail,
            ) from error
        if received_id != client_id:
            raise AttributableAuxiliaryViolation(
                "committee rejects wrong client-id in auxiliary ciphertext",
                category="AUXILIARY_CLIENT_ID_MISMATCH",
                transport_id=client_id,
                committee_id=committee_id,
                expected_round_id=context.iteration,
                received_client_id=received_id,
                received_round_id=received_iteration,
            )
        if received_iteration != context.iteration:
            raise AttributableAuxiliaryViolation(
                "committee rejects stale iteration in auxiliary ciphertext",
                category="AUXILIARY_ROUND_MISMATCH",
                transport_id=client_id,
                committee_id=committee_id,
                expected_round_id=context.iteration,
                received_client_id=received_id,
                received_round_id=received_iteration,
            )
        if len(seed_share) != p.seed_dimension:
            raise AttributableAuxiliaryViolation(
                "committee rejects seed share with wrong dimension",
                category="AUXILIARY_SEED_SHARE_DIMENSION_MISMATCH",
                transport_id=client_id,
                committee_id=committee_id,
                expected_round_id=context.iteration,
                received_client_id=received_id,
                received_round_id=received_iteration,
                expected_seed_dimension=p.seed_dimension,
                received_seed_dimension=len(seed_share),
            )
        for i, value in enumerate(seed_share):
            seed_sum[i] = (seed_sum[i] + value) % p.q
        dig_by_client[client_id] = dig_share
    return CommitteeResponse(
        committee_id=committee_id,
        aggregate_seed_share=seed_sum,
        dig_share_by_client=dig_by_client,
        client_set=list(client_set),
        subset_commitment=subset_commitment,
        auxiliary_view_digest=auxiliary_view_digest,
        round_context_digest=round_context_digest,
    )


def validate_recovery_confirmation_gate(
    env: Environment,
    *,
    submissions: Mapping[int, Submission],
    responses: Sequence[CommitteeResponse],
    client_set: Sequence[int],
    context: RoundContext,
    recovery_manifest: RecoverySubsetManifestV1,
) -> None:
    """Reject any recovery transcript that is not bound to one exact subset."""

    p = env.params
    accepted = sorted(client_set)
    if len(responses) < p.reconstruction_threshold:
        # Preserve the existing public abort reason even though the new gate
        # now detects the condition before server_aggregate reconstruction.
        raise ProtocolAbort("below reconstruction threshold")
    if not accepted or accepted != list(recovery_manifest.ordered_transport_ids):
        raise ProtocolAbort("server recovery subset does not match manifest")
    if recovery_manifest.round_context != context.canonical():
        raise ProtocolAbort("server recovery round context does not match manifest")
    if recovery_manifest.opa_profile_digest != recovery_opa_profile_digest(p):
        raise ProtocolAbort("server recovery OPA profile does not match manifest")

    expected_committee_ids = sorted(env.committee_keys)
    if list(recovery_manifest.committee_ids) != expected_committee_ids:
        raise ProtocolAbort("server committee set does not match recovery manifest")
    response_ids = [response.committee_id for response in responses]
    if len(response_ids) != len(set(response_ids)):
        raise ProtocolAbort("duplicate recovery confirmation response")
    if any(committee_id not in recovery_manifest.committee_ids for committee_id in response_ids):
        raise ProtocolAbort("recovery confirmation contains an unknown committee")

    expected_subset_commitment = recovery_subset_commitment(recovery_manifest)
    expected_round_digest = recovery_round_context_digest(context)
    response_commitments = {response.subset_commitment for response in responses}
    if response_commitments != {expected_subset_commitment}:
        raise ProtocolAbort("committee subset commitments are inconsistent")
    response_round_digests = {response.round_context_digest for response in responses}
    if response_round_digests != {expected_round_digest}:
        raise ProtocolAbort("committee recovery round contexts are inconsistent")

    for response in responses:
        if sorted(response.client_set) != accepted:
            raise ProtocolAbort("committee recovery client set does not match committed subset")
        if set(response.dig_share_by_client) != set(accepted):
            raise ProtocolAbort("committee dig-share set does not match committed subset")
        if len(response.aggregate_seed_share) != p.seed_dimension:
            raise ProtocolAbort("committee aggregate seed share has wrong dimension")
        expected_auxiliary_view = committee_auxiliary_view_digest(
            committee_id=response.committee_id,
            submissions=submissions,
            ordered_transport_ids=accepted,
            subset_commitment=expected_subset_commitment,
        )
        if response.auxiliary_view_digest != expected_auxiliary_view:
            raise ProtocolAbort("committee auxiliary view digest is inconsistent")


def recovery_confirmation_communication_bytes(
    *,
    recovery_manifest: RecoverySubsetManifestV1,
    responses: Sequence[CommitteeResponse],
) -> dict[str, int]:
    subset_commitment = recovery_subset_commitment(recovery_manifest)
    request_payload = canonical_json({
        "recovery_manifest": recovery_manifest.canonical(),
        "subset_commitment": subset_commitment,
    })
    request_bytes = len(request_payload) * len(responses)
    response_bytes = sum(
        len(canonical_json({
            "subset_commitment": response.subset_commitment,
            "auxiliary_view_digest": response.auxiliary_view_digest,
            "round_context_digest": response.round_context_digest,
        }))
        for response in responses
    )
    return {
        "manifest_request_bytes": request_bytes,
        "committee_response_bytes": response_bytes,
        "total_confirmation_bytes": request_bytes + response_bytes,
    }


def server_aggregate(env: Environment, *, submissions: Mapping[int, Submission], responses: Sequence[CommitteeResponse], client_set: Sequence[int], context: RoundContext, expected: Mapping[int, Sequence[int]] | None) -> RoundResult:
    p = env.params
    if len(responses) < p.reconstruction_threshold:
        raise ProtocolAbort("below reconstruction threshold")
    response_ids = [response.committee_id for response in responses]
    if len(set(response_ids)) != len(response_ids):
        raise ProtocolAbort("duplicate committee response")
    accepted = sorted(client_set)
    if not accepted:
        raise ProtocolAbort("empty client intersection")
    if any(sorted(response.client_set) != accepted for response in responses):
        raise ProtocolAbort("committee responses disagree on client intersection")

    mask_recovery_started = time.perf_counter()
    aggregate_seed = shamir_reconstruct_vector({resp.committee_id: resp.aggregate_seed_share for resp in responses}, r=p.reconstruction_threshold, q=p.q)
    digs = {
        client_id: shamir_reconstruct({resp.committee_id: resp.dig_share_by_client[client_id] for resp in responses}, r=p.reconstruction_threshold, q=p.q)
        for client_id in accepted
    }
    aux = prg_expand(derive_public_matrix(env), aggregate_seed, q=p.q, p=p.p)
    mask_recovery_ms = (time.perf_counter() - mask_recovery_started) * 1000.0
    # For the frozen CIFAR-10S profile, the largest unreduced coordinate sum
    # is n * (p - 1), which is safely representable in signed int64.  Delaying
    # reduction until after the vector sum is algebraically identical modulo p.
    max_unreduced_coordinate = p.selected_clients * (p.p - 1)
    if max_unreduced_coordinate > np.iinfo(np.int64).max:
        raise ProtocolAbort("vectorized OPA accumulation exceeds int64 range")
    ct_sum = np.zeros(p.vector_length, dtype=np.int64)
    h_sum = np.zeros(p.vector_length, dtype=np.int64)
    aggregation_ms = 0.0
    for client_id in accepted:
        ct = submissions[client_id].ciphertext
        if len(ct) != p.vector_length:
            raise ProtocolAbort("ciphertext vector length mismatch")
        mask_started = time.perf_counter()
        h = secondary_mask(digs[client_id], iteration=context.iteration, vector_length=p.vector_length, p=p.p)
        mask_recovery_ms += (time.perf_counter() - mask_started) * 1000.0
        accumulation_started = time.perf_counter()
        np.add(ct_sum, np.asarray(ct, dtype=np.int64), out=ct_sum)
        np.add(h_sum, np.asarray(h, dtype=np.int64), out=h_sum)
        aggregation_ms += (time.perf_counter() - accumulation_started) * 1000.0
    decode_started = time.perf_counter()
    residual = (ct_sum % p.p - np.asarray(aux, dtype=np.int64) - h_sum % p.p) % p.p
    aggregate = decode_sum(residual.tolist(), params=p)
    aggregation_ms += (time.perf_counter() - decode_started) * 1000.0

    expected_sum: list[int] | None = None
    exact_match: bool | None = None
    exact_oracle_ms = 0.0
    if expected is not None:
        oracle_started = time.perf_counter()
        expected_sum = [0] * p.vector_length
        for client_id in accepted:
            for i, value in enumerate(expected[client_id]):
                expected_sum[i] += value
        exact_oracle_ms = (time.perf_counter() - oracle_started) * 1000.0
        exact_match = aggregate == expected_sum
    return RoundResult(
        accepted_client_ids=accepted,
        aggregate=aggregate,
        expected_aggregate=expected_sum,
        exact_match=exact_match,
        timings_ms={
            "mask_recovery": mask_recovery_ms,
            "aggregation": aggregation_ms,
            "exact_oracle": exact_oracle_ms,
            "server_unmask_decode": mask_recovery_ms + aggregation_ms,
        },
    )


def aggregate_accepted_submissions(
    env: Environment,
    *,
    submissions: Mapping[int, Submission],
    context: RoundContext,
    expected: Mapping[int, Sequence[int]] | None,
    verify_exact_aggregate: bool = True,
    committee_dropouts: Iterable[int] = (),
    opa_packet_digests: Mapping[int, str] | None = None,
) -> RoundResult:
    """Aggregate already-admitted submissions without re-running clients.

    This is the Phase 2 adapter between the Admission accepted set and the
    faithful OPA committee/server functions.  ``expected`` remains test-only;
    it is used by ``server_aggregate`` solely to report ``exact_match``.
    Performance measurements may explicitly disable that oracle, while all
    callers retain the checked behavior by default.
    """

    if verify_exact_aggregate and expected is None:
        raise ValueError("expected updates are required when exact aggregate verification is enabled")
    if not submissions:
        raise ProtocolAbort("no Admission-accepted OPA submissions")
    committee_ids = set(env.committee_keys)
    accepted = sorted(submissions)
    for transport_id in accepted:
        submission = submissions[transport_id]
        if submission.client_id != transport_id:
            raise ProtocolAbort("Submission routing id does not match accepted-set key")
        if len(submission.ciphertext) != env.params.vector_length:
            raise ProtocolAbort("Admission-accepted ciphertext vector length mismatch")
        if set(submission.encrypted_aux) != committee_ids:
            raise ProtocolAbort("Admission-accepted auxiliary committee set mismatch")
        if verify_exact_aggregate and expected is not None and transport_id not in expected:
            raise ValueError("missing test-only expected update for accepted transport id")

    dropped = set(committee_dropouts)
    if any(committee_id not in committee_ids for committee_id in dropped):
        raise ValueError("unknown committee member in committee_dropouts")

    manifest_started = time.perf_counter()
    if opa_packet_digests is None:
        effective_packet_digests = {
            transport_id: fallback_opa_packet_digest(
                submissions[transport_id], transport_id=transport_id,
            )
            for transport_id in accepted
        }
        admission_digest_source = 0
    else:
        effective_packet_digests = dict(opa_packet_digests)
        admission_digest_source = 1
    recovery_manifest = build_recovery_subset_manifest(
        env,
        context=context,
        ordered_transport_ids=accepted,
        opa_packet_digests=effective_packet_digests,
    )
    manifest_ms = (time.perf_counter() - manifest_started) * 1000.0

    confirmation_timings: dict[str, float] = {}
    started = time.perf_counter()
    responses = [
        committee_combine(
            env,
            committee_id=committee_id,
            submissions=submissions,
            client_set=accepted,
            context=context,
            recovery_manifest=recovery_manifest,
            confirmation_timings_ms=confirmation_timings,
        )
        for committee_id in sorted(committee_ids - dropped)
    ]
    committee_ms = (time.perf_counter() - started) * 1000.0

    gate_started = time.perf_counter()
    validate_recovery_confirmation_gate(
        env,
        submissions=submissions,
        responses=responses,
        client_set=accepted,
        context=context,
        recovery_manifest=recovery_manifest,
    )
    gate_ms = (time.perf_counter() - gate_started) * 1000.0
    communication = recovery_confirmation_communication_bytes(
        recovery_manifest=recovery_manifest,
        responses=responses,
    )

    result = server_aggregate(
        env,
        submissions=submissions,
        responses=responses,
        client_set=accepted,
        context=context,
        expected=expected if verify_exact_aggregate else None,
    )
    result.timings_ms["committee_combine"] = committee_ms
    result.timings_ms["recovery_manifest_generation"] = manifest_ms
    result.timings_ms["committee_confirmation_digest_check"] = confirmation_timings.get(
        "committee_digest_check", 0.0,
    )
    result.timings_ms["recovery_confirmation_server_gate"] = gate_ms
    result.confirmation_metrics = {
        "manifest_generation_ms": manifest_ms,
        "committee_digest_check_ms": confirmation_timings.get("committee_digest_check", 0.0),
        "server_gate_ms": gate_ms,
        "confirmation_total_ms": (
            manifest_ms
            + confirmation_timings.get("committee_digest_check", 0.0)
            + gate_ms
        ),
        "manifest_canonical_bytes": len(canonical_json(recovery_manifest.canonical())),
        "responding_committees": len(responses),
        "admission_packet_digest_source": admission_digest_source,
        **communication,
    }
    return result


def run_round(env: Environment, *, updates: Mapping[int, Sequence[int]], context: RoundContext, client_dropouts: Iterable[int] = (), committee_dropouts: Iterable[int] = (), rng: random.Random | None = None) -> RoundResult:
    p = env.params
    dropped_clients = set(client_dropouts)
    dropped_committees = set(committee_dropouts)
    if any(i not in updates for i in dropped_clients):
        raise ValueError("unknown client in client_dropouts")
    if any(j not in env.committee_keys for j in dropped_committees):
        raise ValueError("unknown committee member in committee_dropouts")

    t0 = time.perf_counter()
    submissions = {i: client_encrypt(env, client_id=i, x=x, context=context, rng=rng) for i, x in sorted(updates.items()) if i not in dropped_clients}
    client_ms = (time.perf_counter() - t0) * 1000.0
    if not submissions:
        raise ProtocolAbort("all selected clients dropped before upload")

    # Figure 2: C is the intersection of received ct and all required encrypted
    # auxiliaries.  The basic construction sends one encrypted share to each m.
    t1 = time.perf_counter()
    committee_ids = set(env.committee_keys)
    client_set = [i for i, submission in sorted(submissions.items()) if len(submission.ciphertext) == p.vector_length and set(submission.encrypted_aux) == committee_ids]
    if not client_set:
        raise ProtocolAbort("empty set intersection")
    intersection_ms = (time.perf_counter() - t1) * 1000.0

    accepted_submissions = {transport_id: submissions[transport_id] for transport_id in client_set}
    result = aggregate_accepted_submissions(
        env,
        submissions=accepted_submissions,
        context=context,
        expected=updates,
        committee_dropouts=dropped_committees,
    )
    result.timings_ms.update({
        "client_encrypt_and_aux": client_ms,
        "server_set_intersection": intersection_ms,
    })
    return result


def sample_updates(params: OPAReferenceParameters, *, rng: random.Random) -> dict[int, list[int]]:
    return {i: [rng.randrange(params.input_max + 1) for _ in range(params.vector_length)] for i in range(1, params.selected_clients + 1)}


def self_tests(seed: int = 20260707) -> dict[str, bool]:
    rng = random.Random(seed)
    params = OPAReferenceParameters()
    env = create_environment(params, rng=rng)
    updates = sample_updates(params, rng=rng)
    context = RoundContext(iteration=7, model_hash="self-test")
    result = run_round(env, updates=updates, context=context, rng=rng)
    tests = {"normal_exact_sum": result.exact_match}

    survivors = sorted(updates)[1:]
    result = run_round(env, updates=updates, context=RoundContext(iteration=8), client_dropouts=[1], rng=rng)
    tests["client_dropout_before_upload"] = result.exact_match and result.accepted_client_ids == survivors

    result = run_round(env, updates=updates, context=RoundContext(iteration=9), committee_dropouts=[5, 4], rng=rng)
    tests["committee_dropout_at_threshold"] = result.exact_match

    try:
        run_round(env, updates=updates, context=RoundContext(iteration=10), committee_dropouts=[3, 4, 5], rng=rng)
        tests["below_threshold_aborts"] = False
    except ProtocolAbort:
        tests["below_threshold_aborts"] = True

    boundary_updates = {i: [params.input_max] * params.vector_length for i in range(1, params.selected_clients + 1)}
    result = run_round(env, updates=boundary_updates, context=RoundContext(iteration=11), rng=rng)
    tests["upper_input_boundary_exact_sum"] = result.exact_match
    return tests
