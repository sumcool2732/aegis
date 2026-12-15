"""Run the Aegis admission and timed-ban lifecycle with real Groth16 proofs."""

from __future__ import annotations

import hashlib
import json
import random
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from protocol.admission.v5_2_upload_bound.runtime_worker_client import (
    AdmissionRuntimeWorkerClient,
    RuntimeWorkerError,
)
from protocol.aggregate.opa_lwr_faithful_reference_v1.core import (
    AttributableAuxiliaryViolation,
    OPAReferenceParameters,
    RoundContext,
    aggregate_accepted_submissions,
    canonical_opa_packet,
    client_encrypt,
    committee_combine,
    create_environment,
)

ROOT = Path(__file__).resolve().parent
SCRIPTS = ROOT / "protocol/admission/v5_2_upload_bound/scripts"
SNARKJS = ROOT / "node_modules/snarkjs/cli.js"
CLIENTS = 5
ROUNDS = 3
BAN_WINDOW = 1
VECTOR_LENGTH = 4
HONEST = (3, 4)
FIXTURE_SEED = hashlib.sha256(b"Aegis research artifact registration fixture").hexdigest()


def check(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, value) -> None:
    path.write_text(json.dumps(value), encoding="utf-8")


def node(script: Path, *arguments, timeout: int = 120) -> str:
    result = subprocess.run(
        ["node", str(script), *(str(argument) for argument in arguments)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=timeout,
    )
    if result.returncode != 0:
        raise RuntimeError(f"{script.name} failed: {result.stderr.strip() or result.stdout.strip()}")
    return result.stdout


def request(worker, operation, payload):
    return worker.request(operation, payload)["result"]


def create_round_state(directory: Path, work: Path, round_id: int, snapshot: Path | None):
    directory.mkdir()
    records = 0 if snapshot is None else len(read_json(snapshot)["records"])
    active_buckets = 0 if records == 0 else 1
    arguments = [
        "--out", directory / "initial_witness.json",
        "--state-out", directory / "state.json",
        "--expected-out", directory / "expected.json",
        "--client-update-out", directory / "client_update.json",
        "--server-update-out", directory / "server_update.json",
        "--schedule-secret", work / "authority.json",
        "--server-state", work / "server.json",
        "--slots", records,
        "--active-buckets", active_buckets,
        "--history-rounds", "1" if active_buckets else "",
        "--round", round_id,
        "--mode", "valid",
        "--model-tag", f"aegis-demo-round-{round_id}",
        "--target-index", HONEST[0],
        "--registration-depth", 9,
        "--registered-client-count", CLIENTS,
        "--registration-master-seed", FIXTURE_SEED,
        "--certificate-valid-until", ROUNDS,
    ]
    if snapshot is not None:
        arguments.extend(["--snapshot", snapshot])
    else:
        arguments.extend(["--batch-witness-dir", work / "clients"])
    node(SCRIPTS / "make_admit_v5_2_upload_bound_input.cjs", *arguments)
    return read_json(directory / "state.json"), read_json(directory / "expected.json")


def prove_and_verify(directory: Path, profile: str, public, witness_input) -> None:
    directory.mkdir()
    stem = f"pi_admit_v5_2_upload_bound_d9_{profile}"
    setup = ROOT / "demo-setup" / profile
    wasm_dir = setup / f"{stem}_js"
    inputs, witness, proof = (directory / name for name in ("input.json", "client.wtns", "proof.json"))
    client_public = directory / "client_public.json"
    server_public = directory / "server_public.json"
    write_json(inputs, witness_input)
    write_json(server_public, [str(value) for value in public])
    node(wasm_dir / "generate_witness.js", wasm_dir / f"{stem}.wasm", inputs, witness)
    node(SNARKJS, "groth16", "prove", setup / f"{stem}_final.zkey", witness, proof, client_public)
    check(read_json(client_public) == read_json(server_public), "Proof and server public inputs differ")
    verdict = node(
        SNARKJS, "groth16", "verify", setup / f"{stem}_verification_key.json", server_public, proof
    )
    check("OK!" in verdict, "The server rejected an expected valid Groth16 proof")


def evidence(round_id, nym, transport_id, packet, digest, violation):
    fields = violation.evidence_fields()
    category = fields.pop("violation_category")
    check(violation.transport_id == transport_id, "Committee report refers to a different submission")
    index, auxiliary = next(
        (index, entry) for index, entry in enumerate(packet["encrypted_aux"])
        if int(entry["committee_id"]) == violation.committee_id
    )
    return {
        "evidence_version": 1,
        "round_id": round_id,
        "source_round_id": round_id,
        "nym_current": nym,
        "transport_id": transport_id,
        "opa_packet_digest": digest,
        "reason_code": violation.reason_code,
        "violation_category": category,
        "check_location": "protocol/aggregate/opa_lwr_faithful_reference_v1/core.py::committee_combine",
        "blacklist_eligible": True,
        "admission_proof_verified": True,
        "packet_binding_verified": True,
        "reproducible_fields": {
            **fields,
            "encrypted_aux_entry_index": index,
            "encrypted_aux_ciphertext_b64": auxiliary["ciphertext_b64"],
            "packet_round_context": packet["round_context"],
        },
    }


def run_demo(work: Path) -> None:
    node(
        SCRIPTS / "schedule_tools.cjs", "--command", "bootstrap",
        "--out", work / "authority.json", "--server-state-out", work / "server.json",
        "--max-rounds", ROUNDS, "--window", BAN_WINDOW, "--schedule-id", "20261210003",
    )
    params = OPAReferenceParameters(
        selected_clients=CLIENTS, committee_size=3, reconstruction_threshold=2,
        seed_dimension=4, vector_length=VECTOR_LENGTH, input_max=16, statistical_security_bits=8,
    )
    environment = create_environment(params)
    snapshot = None
    first_nyms = {}
    with AdmissionRuntimeWorkerClient(timeout_seconds=120) as worker:
        for round_id in range(1, ROUNDS + 1):
            directory = work / f"round-{round_id}"
            state, expected = create_round_state(directory, work, round_id, snapshot)
            active = len(state["snapshot"]["records"])
            check(active == (3 if round_id == 2 else 0), "Unexpected blacklist window")
            profile = "u1_b3" if active else "u0_b0"
            state_key = request(worker, "register_state", {"state": state, "expected": expected})["state_key"]
            context = RoundContext(iteration=round_id, model_hash=str(expected["model_hash"]))
            submissions, updates, digests, violations = {}, {}, {}, []
            blocked, verified = 0, 0
            for client in range(CLIENTS):
                private = read_json(work / "clients" / f"client_{client}" / "witness_input.json")
                precheck = request(worker, "blacklist_precheck", {
                    "state_key": state_key, "client_secret": private["s_i"], "round_id": round_id,
                })
                nym = str(precheck["current_nym"])
                if round_id == 1:
                    first_nyms[client] = nym
                else:
                    check(nym != first_nyms[client], "Expected a new round pseudonym")

                transport_id = 1000 + 10 * round_id + client
                rng = random.Random(1000 + 10 * round_id + client)
                update = tuple(rng.randrange(17) for _ in range(VECTOR_LENGTH))
                stale = round_id == 1 and client not in HONEST
                auxiliary_context = RoundContext(round_id - 1, context.model_hash) if stale else context
                submission = client_encrypt(
                    environment, client_id=transport_id, x=update, context=auxiliary_context, rng=None,
                )
                packet = canonical_opa_packet(
                    environment, submission, transport_id=transport_id,
                    schedule_id=str(expected["schedule_id"]), context=context,
                )
                payload = {"state_key": state_key, "nym_current": nym, "opa_packet": packet}
                public = request(worker, "prepare_admission_public", payload)
                if round_id == 2 and client not in HONEST:
                    check(precheck["blocked"], "A banned client passed the blacklist precheck")
                    try:
                        request(worker, "admission_witness_material", {**payload, "private_witness": private})
                    except RuntimeWorkerError as error:
                        check("blacklist non-membership witness does not exist" in str(error), str(error))
                    else:
                        raise RuntimeError("An active ban allowed construction of a non-membership witness")
                    blocked += 1
                    continue

                check(not precheck["blocked"], "An eligible client was excluded")
                witness = request(worker, "admission_witness_material", {**payload, "private_witness": private})
                prove_and_verify(
                    directory / f"client-{client}", profile, public["public_values"], witness["witness_input"]
                )
                verified += 1
                digest = str(public["upload_statement"]["update_digest"])
                if stale:
                    try:
                        committee_combine(
                            environment, committee_id=1, submissions={transport_id: submission},
                            client_set=[transport_id], context=context,
                        )
                    except AttributableAuxiliaryViolation as violation:
                        check(violation.category == "AUXILIARY_ROUND_MISMATCH", "Unexpected violation")
                        violations.append(evidence(round_id, nym, transport_id, packet, digest, violation))
                    else:
                        raise RuntimeError("Committee accepted the deliberately invalid auxiliary fixture")
                else:
                    submissions[transport_id] = submission
                    updates[transport_id] = update
                    digests[transport_id] = digest

            check(len(submissions) == (5 if round_id == 3 else 2), "Unexpected final set size")
            check(len(violations) == (3 if round_id == 1 else 0), "Unexpected attributable violation count")
            check(blocked == (3 if round_id == 2 else 0), "Unexpected active-ban rejection count")
            result = aggregate_accepted_submissions(
                environment, submissions=submissions, context=context, expected=updates,
                opa_packet_digests=digests,
            )
            expected_sum = tuple(sum(column) for column in zip(*updates.values()))
            check(result.exact_match and tuple(result.aggregate) == expected_sum, "Aggregate differs from plaintext sum")
            print(
                f"Round {round_id}: proofs={verified}, attributable_violations={len(violations)}, "
                f"blocked={blocked}, aggregated={len(submissions)}, plaintext_check=PASS",
                flush=True,
            )

            if round_id < ROUNDS:
                previous = directory / "snapshot.json"
                write_json(previous, state["snapshot"])
                records_path = directory / "violations.json"
                write_json(records_path, violations)
                snapshot = work / f"blacklist-round-{round_id + 1}.json"
                node(
                    SCRIPTS / "blacklist_snapshot_tools.cjs", "--command", "next",
                    "--server-state", work / "server.json", "--previous", previous,
                    "--violations", records_path, "--as-of-round", round_id + 1, "--out", snapshot,
                )
    print("Aegis functional demo: PASS", flush=True)


if __name__ == "__main__":
    if not SNARKJS.is_file():
        raise SystemExit("Run npm ci in the artifact directory before starting the demo.")
    with TemporaryDirectory(prefix=".aegis-demo-", dir=ROOT) as temp:
        run_demo(Path(temp))
