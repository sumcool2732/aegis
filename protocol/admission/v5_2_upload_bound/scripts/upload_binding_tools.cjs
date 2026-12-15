/*
 * V5.2 upload-binding helper.
 *
 * This file binds a Groth16 admission proof to a deterministic commitment of
 * the concrete masked-update packet accepted by the server. It intentionally
 * does NOT prove that the vector was produced by OPA, nor does it validate a
 * norm. Those relations are left for later modules.
 */
const { buildPoseidon } = require('circomlibjs');
const {
  canonicalJson,
  hashToField,
  normalizeField,
} = require('./schedule_tools.cjs');

const DOMAIN_UPLOAD_BIND = 103n;
const PACKET_VERSION = 1;
const DEFAULT_ENCODING_VERSION = 'field-vector-v1';
const DEFAULT_MASKING_SCHEME_ID = 'opaque-masked-update-v1';
const OPA_PACKET_VERSION = 1;
const OPA_PACKET_DIGEST_DOMAIN = 'OPA-CANONICAL-PACKET-DIGEST-V1|';
const OPA_SCHEME = 'opa-lwr-faithful-reference-v1';
const OPA_MODE = 'basic-figure-2-functional-profile';

let poseidonPromise = null;
function poseidonInstance() {
  if (!poseidonPromise) poseidonPromise = buildPoseidon();
  return poseidonPromise;
}
function assertExactKeys(value, allowed, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(`${label} must be an object`);
  const actual = Object.keys(value).sort();
  const expected = [...allowed].sort();
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
    throw new Error(`${label} has unsupported or missing fields`);
  }
}
function boundedString(value, label, maxLength = 128) {
  if (typeof value !== 'string' || value.length === 0 || value.length > maxLength) {
    throw new Error(`${label} must be a non-empty string of at most ${maxLength} characters`);
  }
  return value;
}
function positiveInteger(value, label, max = 1_000_000) {
  if (!Number.isInteger(value) || value < 1 || value > max) throw new Error(`${label} must be an integer in [1, ${max}]`);
  return value;
}
function nonNegativeInteger(value, label, max = Number.MAX_SAFE_INTEGER) {
  if (!Number.isSafeInteger(value) || value < 0 || value > max) throw new Error(`${label} must be an integer in [0, ${max}]`);
  return value;
}
function canonicalDecimal(value, label, { positive = false, upperExclusive = null } = {}) {
  if (typeof value !== 'string' || !/^(0|[1-9][0-9]*)$/.test(value)) {
    throw new Error(`${label} must be a canonical non-negative decimal string`);
  }
  const integer = BigInt(value);
  if (positive && integer === 0n) throw new Error(`${label} must be positive`);
  if (upperExclusive !== null && integer >= upperExclusive) throw new Error(`${label} is outside the permitted range`);
  return value;
}
function boundedAsciiIdentifier(value, label, maxLength = 128) {
  if (typeof value !== 'string' || value.length === 0 || value.length > maxLength || !/^[A-Za-z0-9._:-]+$/.test(value)) {
    throw new Error(`${label} must contain only ASCII letters, digits, '.', '_', ':', or '-'`);
  }
  return value;
}
function canonicalBase64(value, label) {
  if (typeof value !== 'string' || value.length === 0 || value.length % 4 !== 0 ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    throw new Error(`${label} must be standard padded Base64`);
  }
  const decoded = Buffer.from(value, 'base64');
  if (decoded.length === 0 || decoded.toString('base64') !== value) {
    throw new Error(`${label} must decode and re-encode canonically`);
  }
  return value;
}

function normalizeOpaProfile(profile) {
  assertExactKeys(profile, [
    'scheme', 'mode', 'selected_clients_n', 'committee_size_m',
    'reconstruction_threshold_r', 'seed_dimension_lambda', 'vector_length_L',
    'input_domain', 'input_max', 'kappa_s', 'slack_2^kappa_s',
    'delta_n_times_slack', 'q', 'p',
  ], 'opa_profile');
  if (profile.scheme !== OPA_SCHEME) throw new Error('unsupported opa_profile scheme');
  if (profile.mode !== OPA_MODE) throw new Error('unsupported opa_profile mode');
  if (profile.input_domain !== 'nonnegative integers [0,input_max]') throw new Error('unsupported opa_profile input_domain');
  const selectedClients = positiveInteger(profile.selected_clients_n, 'opa_profile.selected_clients_n');
  const committeeSize = positiveInteger(profile.committee_size_m, 'opa_profile.committee_size_m');
  const threshold = positiveInteger(profile.reconstruction_threshold_r, 'opa_profile.reconstruction_threshold_r');
  if (threshold > committeeSize) throw new Error('opa_profile reconstruction threshold exceeds committee size');
  const seedDimension = positiveInteger(profile.seed_dimension_lambda, 'opa_profile.seed_dimension_lambda');
  const vectorLength = positiveInteger(profile.vector_length_L, 'opa_profile.vector_length_L');
  const inputMax = nonNegativeInteger(profile.input_max, 'opa_profile.input_max', 1_000_000_000);
  const kappa = positiveInteger(profile.kappa_s, 'opa_profile.kappa_s', 256);
  const slack = canonicalDecimal(profile['slack_2^kappa_s'], 'opa_profile.slack_2^kappa_s', { positive: true });
  const delta = canonicalDecimal(profile.delta_n_times_slack, 'opa_profile.delta_n_times_slack', { positive: true });
  const q = canonicalDecimal(profile.q, 'opa_profile.q', { positive: true });
  const p = canonicalDecimal(profile.p, 'opa_profile.p', { positive: true });
  if (BigInt(slack) !== (1n << BigInt(kappa))) throw new Error('opa_profile slack does not equal 2^kappa_s');
  if (BigInt(delta) !== BigInt(selectedClients) * BigInt(slack)) throw new Error('opa_profile delta does not equal n*slack');
  if (BigInt(p) >= BigInt(q)) throw new Error('opa_profile requires p < q');
  return {
    scheme: OPA_SCHEME,
    mode: OPA_MODE,
    selected_clients_n: selectedClients,
    committee_size_m: committeeSize,
    reconstruction_threshold_r: threshold,
    seed_dimension_lambda: seedDimension,
    vector_length_L: vectorLength,
    input_domain: 'nonnegative integers [0,input_max]',
    input_max: inputMax,
    kappa_s: kappa,
    'slack_2^kappa_s': slack,
    delta_n_times_slack: delta,
    q,
    p,
  };
}

function normalizeOpaPacket(packet) {
  assertExactKeys(packet, [
    'packet_version', 'transport_id', 'round_context', 'opa_profile',
    'committee_ids', 'ciphertext', 'encrypted_aux',
  ], 'OPA packet');
  if (packet.packet_version !== OPA_PACKET_VERSION) throw new Error('unsupported OPA packet_version');
  const transportId = positiveInteger(packet.transport_id, 'transport_id', 0xFFFFFFFF);

  assertExactKeys(packet.round_context, [
    'schedule_id', 'round_id', 'model_hash', 'matrix_seed_digest',
  ], 'round_context');
  const roundContext = {
    schedule_id: boundedAsciiIdentifier(packet.round_context.schedule_id, 'round_context.schedule_id'),
    round_id: positiveInteger(packet.round_context.round_id, 'round_context.round_id', 0xFFFFFFFF),
    model_hash: normalizeField(packet.round_context.model_hash, 'round_context.model_hash'),
    matrix_seed_digest: String(packet.round_context.matrix_seed_digest),
  };
  if (!/^[0-9a-f]{64}$/.test(roundContext.matrix_seed_digest)) {
    throw new Error('round_context.matrix_seed_digest must be 64 lowercase hex characters');
  }

  const profile = normalizeOpaProfile(packet.opa_profile);
  if (!Array.isArray(packet.committee_ids) || packet.committee_ids.length !== profile.committee_size_m) {
    throw new Error('committee_ids length must equal opa_profile.committee_size_m');
  }
  const committeeIds = packet.committee_ids.map((value, index) =>
    positiveInteger(value, `committee_ids[${index}]`, 0xFFFFFFFF));
  for (let index = 1; index < committeeIds.length; index++) {
    if (committeeIds[index - 1] >= committeeIds[index]) throw new Error('committee_ids must be strictly increasing');
  }

  if (!Array.isArray(packet.ciphertext) || packet.ciphertext.length !== profile.vector_length_L) {
    throw new Error('ciphertext length must equal opa_profile.vector_length_L');
  }
  const p = BigInt(profile.p);
  const ciphertext = packet.ciphertext.map((value, index) =>
    canonicalDecimal(value, `ciphertext[${index}]`, { upperExclusive: p }));

  if (!Array.isArray(packet.encrypted_aux) || packet.encrypted_aux.length !== committeeIds.length) {
    throw new Error('encrypted_aux length must equal committee_ids length');
  }
  const encryptedAux = packet.encrypted_aux.map((entry, index) => {
    assertExactKeys(entry, ['committee_id', 'ciphertext_b64'], `encrypted_aux[${index}]`);
    const committeeId = positiveInteger(entry.committee_id, `encrypted_aux[${index}].committee_id`, 0xFFFFFFFF);
    if (committeeId !== committeeIds[index]) {
      throw new Error('encrypted_aux must be strictly ordered and match committee_ids');
    }
    return {
      committee_id: committeeId,
      ciphertext_b64: canonicalBase64(entry.ciphertext_b64, `encrypted_aux[${index}].ciphertext_b64`),
    };
  });

  return {
    packet_version: OPA_PACKET_VERSION,
    transport_id: transportId,
    round_context: roundContext,
    opa_profile: profile,
    committee_ids: committeeIds,
    ciphertext,
    encrypted_aux: encryptedAux,
  };
}

function canonicalOpaPacket(packet) {
  return canonicalJson(normalizeOpaPacket(packet));
}

function opaPacketDigestFromCanonical(canonicalPacket) {
  if (typeof canonicalPacket !== 'string' || canonicalPacket.length === 0) throw new Error('canonicalPacket must be a non-empty string');
  return hashToField(`${OPA_PACKET_DIGEST_DOMAIN}${canonicalPacket}`).toString();
}

function opaPacketArtifacts(packet) {
  const normalized_packet = normalizeOpaPacket(packet);
  const canonical_packet = canonicalJson(normalized_packet);
  return {
    normalized_packet,
    canonical_packet,
    digest_input: `${OPA_PACKET_DIGEST_DOMAIN}${canonical_packet}`,
    digest: opaPacketDigestFromCanonical(canonical_packet),
  };
}

function opaPacketDigestInput(packet) {
  return opaPacketArtifacts(packet).digest_input;
}

function opaPacketDigest(packet) {
  return opaPacketArtifacts(packet).digest;
}

/*
 * A deterministic logical packet format used only for the binding layer.
 * It is deliberately not treated as a final wire encoding or as a byte-size
 * measurement. Production may replace it with a versioned binary serializer
 * while preserving this exact digest-domain contract.
 */
function normalizeMaskedUpdatePacket(packet) {
  assertExactKeys(packet, [
    'packet_version', 'encoding_version', 'masking_scheme_id',
    'vector_dimension', 'quantization_scale', 'values',
  ], 'masked update packet');
  if (packet.packet_version !== PACKET_VERSION) throw new Error('unsupported masked update packet_version');
  const encodingVersion = boundedString(packet.encoding_version, 'encoding_version');
  const maskingSchemeId = boundedString(packet.masking_scheme_id, 'masking_scheme_id');
  const vectorDimension = positiveInteger(packet.vector_dimension, 'vector_dimension');
  const quantizationScale = boundedString(String(packet.quantization_scale), 'quantization_scale');
  if (!Array.isArray(packet.values) || packet.values.length !== vectorDimension) {
    throw new Error('values length must equal vector_dimension');
  }
  return {
    packet_version: PACKET_VERSION,
    encoding_version: encodingVersion,
    masking_scheme_id: maskingSchemeId,
    vector_dimension: vectorDimension,
    quantization_scale: quantizationScale,
    values: packet.values.map((value, index) => normalizeField(value, `values[${index}]`)),
  };
}
function updateDigest(packet) {
  const normalized = normalizeMaskedUpdatePacket(packet);
  return hashToField(`V5.2-UPLOAD-BOUND-UPDATE-DIGEST|${canonicalJson(normalized)}`).toString();
}
function contextMaterial(expectedContext) {
  assertExactKeys(expectedContext, [
    'protocol_version', 'schedule_id', 'round_id', 'model_hash',
    'registration_epoch', 'registration_root', 'registration_certificate_hash',
    'snapshot_version', 'previous_snapshot_root', 'snapshot_root',
    'active_bucket_count', 'circuit_profile_id',
  ], 'expected context');
  return {
    protocol_version: boundedString(String(expectedContext.protocol_version), 'protocol_version'),
    schedule_id: boundedString(String(expectedContext.schedule_id), 'schedule_id'),
    round_id: positiveInteger(expectedContext.round_id, 'round_id'),
    model_hash: normalizeField(expectedContext.model_hash, 'model_hash'),
    registration_epoch: positiveInteger(expectedContext.registration_epoch, 'registration_epoch'),
    registration_root: normalizeField(expectedContext.registration_root, 'registration_root'),
    registration_certificate_hash: boundedString(String(expectedContext.registration_certificate_hash), 'registration_certificate_hash', 128),
    snapshot_version: positiveInteger(expectedContext.snapshot_version, 'snapshot_version'),
    previous_snapshot_root: normalizeField(expectedContext.previous_snapshot_root, 'previous_snapshot_root'),
    snapshot_root: normalizeField(expectedContext.snapshot_root, 'snapshot_root'),
    active_bucket_count: nonNegativeInteger(expectedContext.active_bucket_count, 'active_bucket_count'),
    circuit_profile_id: boundedString(String(expectedContext.circuit_profile_id), 'circuit_profile_id'),
  };
}
function contextDigest(expectedContext) {
  return hashToField(`V5.2-UPLOAD-BOUND-CONTEXT-DIGEST|${canonicalJson(contextMaterial(expectedContext))}`).toString();
}
async function computeUploadBinding({ nymCurrent, contextDigest: context, updateDigest: update }) {
  const nym = BigInt(normalizeField(nymCurrent, 'nymCurrent'));
  const ctx = BigInt(normalizeField(context, 'contextDigest'));
  const upd = BigInt(normalizeField(update, 'updateDigest'));
  const poseidon = await poseidonInstance();
  const F = poseidon.F;
  const H = (left, right) => F.toObject(poseidon([BigInt(left), BigInt(right)]));
  const contextAndUpdate = H(ctx, upd);
  const nymAndStatement = H(nym, contextAndUpdate);
  return H(DOMAIN_UPLOAD_BIND, nymAndStatement).toString();
}
async function buildUploadStatement({ expectedContext, nymCurrent, maskedUpdate }) {
  const normalizedPacket = normalizeMaskedUpdatePacket(maskedUpdate);
  const context_digest = contextDigest(expectedContext);
  const update_digest = updateDigest(normalizedPacket);
  const upload_binding = await computeUploadBinding({
    nymCurrent,
    contextDigest: context_digest,
    updateDigest: update_digest,
  });
  return {
    normalized_packet: normalizedPacket,
    context_digest,
    update_digest,
    upload_binding,
  };
}

async function buildOpaUploadStatement({ expectedContext, nymCurrent, opaPacket, timingsNs = null }) {
  let started = process.hrtime.bigint();
  const packetArtifacts = opaPacketArtifacts(opaPacket);
  if (timingsNs) timingsNs.opa_packet_normalize_canonical_hash_core_ns = Number(process.hrtime.bigint() - started);
  const normalizedPacket = packetArtifacts.normalized_packet;
  started = process.hrtime.bigint();
  const expectedMaterial = contextMaterial(expectedContext);
  if (normalizedPacket.round_context.schedule_id !== expectedMaterial.schedule_id ||
      normalizedPacket.round_context.round_id !== expectedMaterial.round_id ||
      normalizedPacket.round_context.model_hash !== expectedMaterial.model_hash) {
    throw new Error('OPA packet round_context does not match authenticated Admission context');
  }
  if (timingsNs) timingsNs.opa_expected_context_check_core_ns = Number(process.hrtime.bigint() - started);
  started = process.hrtime.bigint();
  const context_digest = contextDigest(expectedContext);
  const update_digest = packetArtifacts.digest;
  if (timingsNs) timingsNs.context_and_packet_digest_core_ns = Number(process.hrtime.bigint() - started);
  started = process.hrtime.bigint();
  const upload_binding = await computeUploadBinding({
    nymCurrent,
    contextDigest: context_digest,
    updateDigest: update_digest,
  });
  if (timingsNs) timingsNs.upload_binding_poseidon_core_ns = Number(process.hrtime.bigint() - started);
  return {
    normalized_packet: normalizedPacket,
    context_digest,
    update_digest,
    upload_binding,
  };
}

async function buildOpaUploadStatementFromDigest({ expectedContext, nymCurrent, opaPacketDigest, opaRoundContext, timingsNs = null }) {
  let started = process.hrtime.bigint();
  assertExactKeys(opaRoundContext, ['schedule_id', 'round_id', 'model_hash', 'matrix_seed_digest'], 'round_context');
  const expectedMaterial = contextMaterial(expectedContext);
  if (opaRoundContext.schedule_id !== expectedMaterial.schedule_id ||
      opaRoundContext.round_id !== expectedMaterial.round_id ||
      String(opaRoundContext.model_hash) !== expectedMaterial.model_hash) {
    throw new Error('OPA packet round_context does not match authenticated Admission context');
  }
  if (timingsNs) timingsNs.opa_expected_context_check_core_ns = Number(process.hrtime.bigint() - started);
  started = process.hrtime.bigint();
  const context_digest = contextDigest(expectedContext);
  const update_digest = normalizeField(opaPacketDigest, 'opaPacketDigest');
  if (timingsNs) timingsNs.context_and_packet_digest_core_ns = Number(process.hrtime.bigint() - started);
  started = process.hrtime.bigint();
  const upload_binding = await computeUploadBinding({
    nymCurrent,
    contextDigest: context_digest,
    updateDigest: update_digest,
  });
  if (timingsNs) timingsNs.upload_binding_poseidon_core_ns = Number(process.hrtime.bigint() - started);
  return { context_digest, update_digest, upload_binding };
}

module.exports = {
  DOMAIN_UPLOAD_BIND,
  PACKET_VERSION,
  DEFAULT_ENCODING_VERSION,
  DEFAULT_MASKING_SCHEME_ID,
  OPA_PACKET_VERSION,
  OPA_PACKET_DIGEST_DOMAIN,
  OPA_SCHEME,
  OPA_MODE,
  normalizeOpaPacket,
  canonicalOpaPacket,
  opaPacketArtifacts,
  opaPacketDigestFromCanonical,
  opaPacketDigestInput,
  opaPacketDigest,
  normalizeMaskedUpdatePacket,
  updateDigest,
  contextMaterial,
  contextDigest,
  computeUploadBinding,
  buildUploadStatement,
  buildOpaUploadStatement,
  buildOpaUploadStatementFromDigest,
};
