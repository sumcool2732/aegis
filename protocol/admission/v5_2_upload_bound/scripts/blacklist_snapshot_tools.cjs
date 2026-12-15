/* Phase 3 glue for the existing signed v5.2 single-level timed blacklist. */
const { buildPoseidon } = require('circomlibjs');
const {
  GENESIS_SNAPSHOT_ROOT,
  compareRecords,
  containsPrivateScheduleMaterial,
  issueSnapshot,
  loadPublicSchedule,
  loadSchedule,
  loadServerState,
  normalizeField,
  publicScheduleMatchesState,
  readJson,
  validateAdmissionState,
  verifySnapshot,
} = require('./schedule_tools.cjs');
const { atomicWriteJson } = require('./admission_service.cjs');

const DOMAIN_NYM = 102n;
const FIELD_MODULUS = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const POST_ADMISSION_OPA_AUX_INVALID = 'POST_ADMISSION_OPA_AUX_INVALID';
const SUPPORTED_AUXILIARY_VIOLATION_CATEGORIES = new Set([
  'AUXILIARY_DECRYPTION_FAILED',
  'AUXILIARY_ENVELOPE_INVALID',
  'AUXILIARY_CLIENT_ID_MISMATCH',
  'AUXILIARY_ROUND_MISMATCH',
  'AUXILIARY_SEED_SHARE_DIMENSION_MISMATCH',
]);
let poseidonPromise = null;
function poseidonInstance() {
  if (!poseidonPromise) poseidonPromise = buildPoseidon();
  return poseidonPromise;
}

function arg(name, fallback = null) {
  const index = process.argv.indexOf(name);
  return index >= 0 && index + 1 < process.argv.length ? process.argv[index + 1] : fallback;
}
function required(name) {
  const value = arg(name);
  if (value === null) throw new Error(`Missing ${name}`);
  return value;
}
function positiveInteger(value, label) {
  const number = Number(value);
  if (!Number.isInteger(number) || number < 1) throw new Error(`${label} must be a positive integer`);
  return number;
}
function mod(value) {
  const result = BigInt(value) % FIELD_MODULUS;
  return result >= 0n ? result : result + FIELD_MODULUS;
}
function powMod(base, exponent) {
  let result = 1n;
  let factor = mod(base);
  let power = BigInt(exponent);
  while (power > 0n) {
    if ((power & 1n) === 1n) result = mod(result * factor);
    factor = mod(factor * factor);
    power >>= 1n;
  }
  return result;
}
function inverseOrNull(value) {
  const normalized = mod(value);
  return normalized === 0n ? null : powMod(normalized, FIELD_MODULUS - 2n);
}
function verifyTrustedSnapshot(trustState, snapshot) {
  const result = verifySnapshot(snapshot, trustState.manifest);
  if (!result.ok) throw new Error(`Untrusted snapshot: ${result.reason}`);
  return result;
}

function buildGenesisSnapshot(publisherState, { asOfRound = 1 } = {}) {
  if (asOfRound !== 1) throw new Error('The Phase 3 genesis snapshot must be issued for round 1');
  return issueSnapshot(publisherState, {
    snapshotVersion: 1,
    asOfRound,
    previousSnapshotRoot: GENESIS_SNAPSHOT_ROOT,
    historyRoundIds: [],
    records: [],
  });
}

function eligibleRecords(violations, sourceRound) {
  if (!Array.isArray(violations)) throw new Error('violations must be an array');
  const records = [];
  for (const [index, evidence] of violations.entries()) {
    if (!evidence || typeof evidence !== 'object' || Array.isArray(evidence)) throw new Error(`violations[${index}] must be an object`);
    if (evidence.blacklist_eligible !== true) continue;
    if (evidence.source_round_id !== sourceRound || evidence.round_id !== sourceRound) {
      throw new Error(`violations[${index}] source round does not match the completed round`);
    }
    if (evidence.reason_code !== POST_ADMISSION_OPA_AUX_INVALID ||
        evidence.check_location !== 'protocol/aggregate/opa_lwr_faithful_reference_v1/core.py::committee_combine' ||
        evidence.admission_proof_verified !== true || evidence.packet_binding_verified !== true) {
      throw new Error(`violations[${index}] is not a supported verified Phase 3 violation`);
    }
    if (!SUPPORTED_AUXILIARY_VIOLATION_CATEGORIES.has(evidence.violation_category)) {
      throw new Error(`violations[${index}] has an unsupported auxiliary violation category`);
    }
    normalizeField(evidence.opa_packet_digest, `violations[${index}].opa_packet_digest`);
    const fields = evidence.reproducible_fields;
    if (!Number.isInteger(evidence.transport_id) || evidence.transport_id < 1 ||
        !fields || typeof fields !== 'object' || Array.isArray(fields) ||
        !Number.isInteger(fields.committee_id) || fields.committee_id < 1 ||
        fields.expected_client_id !== evidence.transport_id ||
        fields.expected_round_id !== sourceRound ||
        !Number.isInteger(fields.encrypted_aux_entry_index) || fields.encrypted_aux_entry_index < 0 ||
        typeof fields.encrypted_aux_ciphertext_b64 !== 'string' || !fields.encrypted_aux_ciphertext_b64 ||
        !fields.packet_round_context || fields.packet_round_context.round_id !== sourceRound) {
      throw new Error(`violations[${index}] lacks reproducible client-bound auxiliary evidence`);
    }
    if (evidence.violation_category === 'AUXILIARY_CLIENT_ID_MISMATCH' &&
        (!Number.isInteger(fields.received_aux_client_id) || fields.received_aux_client_id === evidence.transport_id)) {
      throw new Error(`violations[${index}] lacks a reproducible client-id mismatch`);
    }
    if (evidence.violation_category === 'AUXILIARY_ROUND_MISMATCH' &&
        (!Number.isInteger(fields.received_aux_iteration) || fields.received_aux_iteration === sourceRound)) {
      throw new Error(`violations[${index}] lacks a reproducible round mismatch`);
    }
    if (evidence.violation_category === 'AUXILIARY_SEED_SHARE_DIMENSION_MISMATCH' &&
        (!Number.isInteger(fields.expected_seed_dimension) || fields.expected_seed_dimension < 0 ||
         !Number.isInteger(fields.received_seed_dimension) || fields.received_seed_dimension < 0 ||
         fields.expected_seed_dimension === fields.received_seed_dimension)) {
      throw new Error(`violations[${index}] lacks a reproducible seed-dimension mismatch`);
    }
    if (evidence.violation_category === 'AUXILIARY_DECRYPTION_FAILED' &&
        fields.failure_detail !== 'committee failed to decrypt auxiliary ciphertext') {
      throw new Error(`violations[${index}] lacks a reproducible auxiliary decryption failure`);
    }
    if (evidence.violation_category === 'AUXILIARY_ENVELOPE_INVALID' &&
        !['malformed auxiliary envelope', 'unsupported auxiliary envelope version', 'auxiliary envelope length mismatch'].includes(fields.failure_detail)) {
      throw new Error(`violations[${index}] lacks a reproducible auxiliary envelope failure`);
    }
    records.push({
      source_round_id: sourceRound,
      old_nym: normalizeField(evidence.nym_current, `violations[${index}].nym_current`),
    });
  }
  return records;
}

function buildNextSnapshot(publisherState, { previousSnapshot, asOfRound, violations = [] }) {
  verifyTrustedSnapshot(publisherState, previousSnapshot);
  if (asOfRound !== previousSnapshot.as_of_round + 1) throw new Error('Snapshots must advance exactly one round');
  if (asOfRound > publisherState.manifest.max_rounds) throw new Error('Next snapshot is outside the signed schedule');

  const window = publisherState.manifest.blacklist_window;
  const retained = previousSnapshot.records.filter(record =>
    asOfRound - record.source_round_id <= window
  ).map(record => ({ ...record }));
  const additions = eligibleRecords(violations, previousSnapshot.as_of_round);
  const unique = new Map();
  for (const record of [...retained, ...additions]) {
    unique.set(`${record.source_round_id}:${record.old_nym}`, record);
  }
  const records = [...unique.values()].sort(compareRecords);
  const historyRoundIds = [...new Set(records.map(record => record.source_round_id))].sort((a, b) => a - b);
  const snapshot = issueSnapshot(publisherState, {
    snapshotVersion: previousSnapshot.snapshot_version + 1,
    asOfRound,
    previousSnapshotRoot: previousSnapshot.snapshot_root,
    historyRoundIds,
    records,
  });
  verifyTrustedSnapshot(publisherState, snapshot);
  if (snapshot.previous_snapshot_root !== previousSnapshot.snapshot_root) throw new Error('Snapshot chain root mismatch');
  return {
    snapshot,
    transition: {
      source_round_id: previousSnapshot.as_of_round,
      as_of_round: asOfRound,
      previous_B: previousSnapshot.records.length,
      retained_B: retained.length,
      eligible_additions: additions.length,
      next_B: records.length,
      next_U: historyRoundIds.length,
      expired_count: previousSnapshot.records.length - retained.length,
    },
  };
}

async function deriveNym(secret, xi) {
  const poseidon = await poseidonInstance();
  const F = poseidon.F;
  const H = (left, right) => F.toObject(poseidon([BigInt(left), BigInt(right)]));
  const key = H(DOMAIN_NYM, BigInt(secret));
  return H(key, BigInt(xi)).toString();
}

async function precheckClient(schedule, { snapshot, clientSecret, roundId }) {
  verifyTrustedSnapshot(schedule, snapshot);
  return precheckClientTrustedSnapshot(schedule, { snapshot, clientSecret, roundId });
}

async function precheckClientTrustedSnapshot(schedule, { snapshot, clientSecret, roundId }) {
  if (snapshot.as_of_round !== roundId) throw new Error('Snapshot does not belong to the requested round');
  const poseidon = await poseidonInstance();
  const F = poseidon.F;
  const H = (left, right) => F.toObject(poseidon([BigInt(left), BigInt(right)]));
  const key = H(DOMAIN_NYM, BigInt(clientSecret));
  const nymAtRound = sourceRound => H(key, BigInt(schedule.xi_entries[sourceRound - 1])).toString();
  const currentNym = nymAtRound(roundId);
  const hits = [];
  for (const record of snapshot.records) {
    const historicalNym = nymAtRound(record.source_round_id);
    if (historicalNym === record.old_nym) hits.push({
      source_round_id: record.source_round_id,
      old_nym: record.old_nym,
    });
  }
  return {
    round_id: roundId,
    blocked: hits.length > 0,
    hit_count: hits.length,
    hits,
    current_nym: currentNym,
  };
}

async function precheckClientPublicState({ state, expected, publicSchedule = null, clientSecret, roundId }) {
  if (containsPrivateScheduleMaterial(state) || containsPrivateScheduleMaterial(expected)) {
    throw new Error('Public precheck state contains authority-private schedule material');
  }
  const validation = validateAdmissionState(state, expected);
  if (!validation.ok) throw new Error(`Untrusted public round state: ${validation.reason}`);
  if (publicSchedule !== null) {
    const match = publicScheduleMatchesState(publicSchedule, state, expected);
    if (!match.ok) throw new Error(`Public schedule mismatch: ${match.reason}`);
  }
  const statement = state.round_bundle.statement;
  const snapshot = state.snapshot;
  if (statement.round_id !== roundId || snapshot.as_of_round !== roundId) {
    throw new Error('Public round state does not belong to the requested round');
  }
  const historyIndex = new Map(statement.history_round_ids.map((sourceRound, index) => [sourceRound, index]));
  const poseidon = await poseidonInstance();
  const F = poseidon.F;
  const H = (left, right) => F.toObject(poseidon([BigInt(left), BigInt(right)]));
  const key = H(DOMAIN_NYM, BigInt(clientSecret));
  const currentNym = H(key, BigInt(statement.xi_current)).toString();
  const hits = [];
  for (const record of snapshot.records) {
    const index = historyIndex.get(record.source_round_id);
    if (index === undefined) throw new Error('Blacklist record has no authenticated historical xi');
    const historicalNym = H(key, BigInt(statement.xi_history[index])).toString();
    if (historicalNym === record.old_nym) hits.push({
      source_round_id: record.source_round_id,
      old_nym: record.old_nym,
    });
  }
  return {
    round_id: roundId,
    blocked: hits.length > 0,
    hit_count: hits.length,
    hits,
    current_nym: currentNym,
  };
}

async function buildNonmembershipWitnessPublicState({ state, expected, publicSchedule = null, clientSecret, roundId }) {
  const precheck = await precheckClientPublicState({
    state, expected, publicSchedule, clientSecret, roundId,
  });
  const statement = state.round_bundle.statement;
  const snapshot = state.snapshot;
  const historyIndex = new Map(statement.history_round_ids.map((sourceRound, index) => [sourceRound, index]));
  const poseidon = await poseidonInstance();
  const F = poseidon.F;
  const H = (left, right) => F.toObject(poseidon([BigInt(left), BigInt(right)]));
  const key = H(DOMAIN_NYM, BigInt(clientSecret));
  let product = 1n;
  for (const record of snapshot.records) {
    const index = historyIndex.get(record.source_round_id);
    if (index === undefined) throw new Error('Blacklist record has no authenticated historical xi');
    const historicalNym = H(key, BigInt(statement.xi_history[index]));
    product = mod(product * mod(historicalNym - BigInt(record.old_nym)));
  }
  const nonzeroProductInverse = inverseOrNull(product);
  return {
    ...precheck,
    nonmembership_product: product.toString(),
    nonzero_product_inverse: nonzeroProductInverse === null ? null : nonzeroProductInverse.toString(),
  };
}

module.exports = {
  buildGenesisSnapshot,
  buildNonmembershipWitnessPublicState,
  buildNextSnapshot,
  deriveNym,
  eligibleRecords,
  precheckClient,
  precheckClientPublicState,
  precheckClientTrustedSnapshot,
  verifyTrustedSnapshot,
};

if (require.main === module) {
  (async () => {
    const command = required('--command');
    if (command === 'genesis') {
      const serverStatePath = arg('--server-state');
      const publisherState = serverStatePath === null
        ? loadSchedule(required('--schedule-secret'))
        : loadServerState(serverStatePath);
      const snapshot = buildGenesisSnapshot(publisherState, { asOfRound: positiveInteger(arg('--round', '1'), '--round') });
      const out = required('--out');
      atomicWriteJson(out, snapshot);
      console.log(JSON.stringify({ out, B: 0, U: 0, snapshot_root: snapshot.snapshot_root }));
    } else if (command === 'next') {
      const serverStatePath = arg('--server-state');
      const publisherState = serverStatePath === null
        ? loadSchedule(required('--schedule-secret'))
        : loadServerState(serverStatePath);
      const previousSnapshot = readJson(required('--previous'));
      const violations = readJson(required('--violations'));
      const result = buildNextSnapshot(publisherState, {
        previousSnapshot,
        asOfRound: positiveInteger(required('--as-of-round'), '--as-of-round'),
        violations,
      });
      const out = required('--out');
      atomicWriteJson(out, result.snapshot);
      console.log(JSON.stringify({ out, ...result.transition }));
    } else if (command === 'precheck') {
      const publicStatePath = arg('--public-state');
      const result = publicStatePath !== null
        ? await precheckClientPublicState({
          state: readJson(publicStatePath),
          expected: readJson(required('--expected-context')),
          publicSchedule: arg('--public-schedule') === null ? null : loadPublicSchedule(arg('--public-schedule')),
          clientSecret: required('--client-secret'),
          roundId: positiveInteger(required('--round'), '--round'),
        })
        : await precheckClient(loadSchedule(required('--schedule-secret')), {
          snapshot: readJson(required('--snapshot')),
          clientSecret: required('--client-secret'),
          roundId: positiveInteger(required('--round'), '--round'),
        });
      console.log(JSON.stringify(result));
    } else {
      throw new Error(`Unknown --command ${command}`);
    }
  })().catch(error => {
    console.error(error.stack || error);
    process.exit(1);
  });
}
