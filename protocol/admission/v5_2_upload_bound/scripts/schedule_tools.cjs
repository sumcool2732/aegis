/*
 * V5.2-upload-bound: authenticated external state tooling.
 *
 * This module deliberately keeps signatures, registration-epoch certificates,
 * snapshot-chain validation, and server policy checks outside Groth16. The
 * Circom relation is unchanged from v5.1-lite.
 *
 * Version 2 compatibility uses one issuer key for every signature. Version 3
 * separates the offline registration issuer from the semi-honest server that
 * publishes dynamic blacklist snapshots and round bundles. The split remains
 * outside Groth16 and therefore does not change the circuit relation.
 */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const FIELD_MODULUS = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const PROTOCOL_VERSION = 'v5.2-upload-bound-external-auth-v1';
const GENESIS_SNAPSHOT_ROOT = '0';
const LEGACY_PUBLIC_SCHEDULE_FORMAT = 'v5.2-public-schedule-v1';
const PUBLIC_SCHEDULE_FORMAT = 'v5.2-public-schedule-v2';
const SERVER_STATE_FORMAT = 'v5.2-server-blacklist-state-v1';

function arg(name, fallback = null) {
  const i = process.argv.indexOf(name);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : fallback;
}
function required(name) {
  const value = arg(name);
  if (value === null) throw new Error(`Missing ${name}`);
  return value;
}
function canonicalJson(value) {
  if (value === null) return 'null';
  if (typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || !Number.isInteger(value)) throw new Error('Only finite integer numbers are allowed in signed payloads');
    return String(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (typeof value === 'object') {
    const keys = Object.keys(value).sort();
    return `{${keys.map(key => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`;
  }
  throw new Error(`Unsupported signed-payload type: ${typeof value}`);
}
function sha256(...parts) {
  const h = crypto.createHash('sha256');
  for (const part of parts) h.update(Buffer.isBuffer(part) ? part : Buffer.from(String(part), 'utf8'));
  return h.digest();
}
function sha256Hex(...parts) { return sha256(...parts).toString('hex'); }
function fieldFromDigest(buffer) {
  const value = BigInt(`0x${buffer.toString('hex')}`) % FIELD_MODULUS;
  return value === 0n ? 1n : value;
}
function hashToField(label) { return fieldFromDigest(sha256('V5.2-UPLOAD-BOUND-FIELD|', label)); }
function isFieldDecimal(value) {
  try {
    const v = BigInt(String(value));
    return v >= 0n && v < FIELD_MODULUS && String(v) === String(value);
  } catch (_) {
    return false;
  }
}
function normalizeField(value, label) {
  if (!isFieldDecimal(value)) throw new Error(`${label} must be a canonical BN254 field decimal`);
  return String(value);
}
function keyId(publicKeyPem) {
  const der = crypto.createPublicKey(publicKeyPem).export({ type: 'spki', format: 'der' });
  return sha256Hex('V5.2-UPLOAD-BOUND-KEY-ID|', der);
}
function sign(value, privateKeyPem) {
  return crypto.sign(null, Buffer.from(value, 'utf8'), privateKeyPem).toString('base64');
}
function verify(value, signatureB64, publicKeyPem) {
  return crypto.verify(null, Buffer.from(value, 'utf8'), publicKeyPem, Buffer.from(signatureB64, 'base64'));
}
function readJson(file) { return JSON.parse(fs.readFileSync(file, 'utf8')); }
function writeJson(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, `${JSON.stringify(data, null, 2)}\n`);
}

function leafHash(scheduleId, roundId, xi) {
  return sha256('V5.2-UPLOAD-BOUND-SCHEDULE-LEAF|', scheduleId, '|', roundId, '|', xi);
}
function nodeHash(left, right) { return sha256('V5.2-UPLOAD-BOUND-SCHEDULE-NODE|', left, right); }
function buildTree(entries, scheduleId) {
  let width = 1;
  while (width < entries.length) width <<= 1;
  const leaves = [];
  for (let round = 1; round <= width; round++) {
    leaves.push(round <= entries.length
      ? leafHash(scheduleId, round, entries[round - 1])
      : sha256('V5.2-UPLOAD-BOUND-SCHEDULE-PAD|', scheduleId, '|', round));
  }
  const levels = [leaves];
  let current = leaves;
  while (current.length > 1) {
    const next = [];
    for (let i = 0; i < current.length; i += 2) next.push(nodeHash(current[i], current[i + 1]));
    levels.push(next);
    current = next;
  }
  return levels;
}
function merklePath(levels, roundId) {
  let index = roundId - 1;
  const result = [];
  for (let level = 0; level < levels.length - 1; level++) {
    const siblingIndex = index ^ 1;
    result.push({ sibling_hex: levels[level][siblingIndex].toString('hex'), sibling_on_left: siblingIndex < index });
    index = Math.floor(index / 2);
  }
  return result;
}
function verifyEntry(manifest, entry) {
  if (!entry || !Number.isInteger(entry.round_id) || entry.round_id < 1 || entry.round_id > manifest.max_rounds) return false;
  if (!isFieldDecimal(entry.xi)) return false;
  let current = leafHash(manifest.schedule_id, entry.round_id, entry.xi);
  if (!Array.isArray(entry.merkle_path)) return false;
  for (const step of entry.merkle_path) {
    if (!step || typeof step.sibling_hex !== 'string' || typeof step.sibling_on_left !== 'boolean') return false;
    const sibling = Buffer.from(step.sibling_hex, 'hex');
    if (sibling.length !== 32) return false;
    current = step.sibling_on_left ? nodeHash(sibling, current) : nodeHash(current, sibling);
  }
  return current.toString('hex') === manifest.merkle_root_hex;
}

function manifestPayload(manifest) {
  const payload = {
    protocol_version: manifest.protocol_version,
    version: manifest.version,
    schedule_id: manifest.schedule_id,
    max_rounds: manifest.max_rounds,
    blacklist_window: manifest.blacklist_window,
    merkle_root_hex: manifest.merkle_root_hex,
    issuer_key_id: manifest.issuer_key_id,
    issuer_public_key_pem: manifest.issuer_public_key_pem,
  };
  if (manifest.version >= 3) {
    payload.server_state_publisher_key_id = manifest.server_state_publisher_key_id;
    payload.server_state_publisher_public_key_pem = manifest.server_state_publisher_public_key_pem;
  }
  return canonicalJson(payload);
}
function registrationCertificatePayload(certificate) {
  return canonicalJson({
    protocol_version: certificate.protocol_version,
    schedule_id: certificate.schedule_id,
    registration_epoch: certificate.registration_epoch,
    registration_root: certificate.registration_root,
    issuer_key_id: certificate.issuer_key_id,
    valid_from_round: certificate.valid_from_round,
    valid_until_round: certificate.valid_until_round,
    enrollment_policy_version: certificate.enrollment_policy_version,
  });
}
function registrationCertificateHash(certificate) {
  return sha256Hex('V5.2-UPLOAD-BOUND-REGISTRATION-CERT|', canonicalJson(certificate));
}
function snapshotPayload(snapshot) {
  return canonicalJson({
    protocol_version: snapshot.protocol_version,
    schedule_id: snapshot.schedule_id,
    snapshot_version: snapshot.snapshot_version,
    as_of_round: snapshot.as_of_round,
    previous_snapshot_root: snapshot.previous_snapshot_root,
    history_round_ids: snapshot.history_round_ids,
    records: snapshot.records,
    active_bucket_count: snapshot.active_bucket_count,
    publisher_key_id: snapshot.publisher_key_id,
  });
}
function snapshotRoot(snapshot) {
  return hashToField(`V5.2-UPLOAD-BOUND-SNAPSHOT-ROOT|${snapshotPayload(snapshot)}`).toString();
}
function roundPayload(statement) {
  return canonicalJson({
    protocol_version: statement.protocol_version,
    schedule_id: statement.schedule_id,
    round_id: statement.round_id,
    xi_current: statement.xi_current,
    history_round_ids: statement.history_round_ids,
    xi_history: statement.xi_history,
    model_hash: statement.model_hash,
    registration_epoch: statement.registration_epoch,
    registration_root: statement.registration_root,
    registration_certificate_hash: statement.registration_certificate_hash,
    snapshot_version: statement.snapshot_version,
    previous_snapshot_root: statement.previous_snapshot_root,
    snapshot_root: statement.snapshot_root,
    active_bucket_count: statement.active_bucket_count,
    circuit_profile_id: statement.circuit_profile_id,
  });
}

function bootstrapSchedule({ out, serverStateOut = null, maxRounds, window, scheduleId }) {
  if (!Number.isInteger(maxRounds) || maxRounds < 2) throw new Error('maxRounds must be >= 2');
  if (!Number.isInteger(window) || window < 1) throw new Error('window must be >= 1');
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const issuerPublic = publicKey.export({ type: 'spki', format: 'pem' });
  const issuerPrivate = privateKey.export({ type: 'pkcs8', format: 'pem' });
  let serverPublic = null;
  let serverPrivate = null;
  if (serverStateOut !== null) {
    const serverPair = crypto.generateKeyPairSync('ed25519');
    serverPublic = serverPair.publicKey.export({ type: 'spki', format: 'pem' });
    serverPrivate = serverPair.privateKey.export({ type: 'pkcs8', format: 'pem' });
  }
  const entries = [];
  const seenXi = new Set();
  for (let round = 1; round <= maxRounds; round++) {
    let xi;
    do {
      xi = fieldFromDigest(sha256('V5.2-UPLOAD-BOUND-SCHEDULE-XI|', scheduleId, '|', round, '|', crypto.randomBytes(32))).toString();
    } while (seenXi.has(xi));
    seenXi.add(xi);
    entries.push(xi);
  }
  const levels = buildTree(entries, String(scheduleId));
  const manifest = {
    protocol_version: PROTOCOL_VERSION,
    version: serverStateOut === null ? 2 : 3,
    schedule_id: String(scheduleId),
    max_rounds: maxRounds,
    blacklist_window: window,
    merkle_root_hex: levels.at(-1)[0].toString('hex'),
    issuer_key_id: keyId(issuerPublic),
    issuer_public_key_pem: issuerPublic,
  };
  if (serverStateOut !== null) {
    manifest.server_state_publisher_key_id = keyId(serverPublic);
    manifest.server_state_publisher_public_key_pem = serverPublic;
  }
  const schedule = {
    manifest: { ...manifest, manifest_signature_b64: sign(manifestPayload(manifest), issuerPrivate) },
    // Test-only fixture secret. Production keeps this signer away from clients.
    issuer_private_key_pem: issuerPrivate,
    xi_entries: entries,
  };
  writeJson(out, schedule);
  if (serverStateOut !== null) {
    writeJson(serverStateOut, {
      format: SERVER_STATE_FORMAT,
      manifest: schedule.manifest,
      server_state_publisher_private_key_pem: serverPrivate,
      xi_entries: entries,
    });
  }
  return schedule;
}
function loadSchedule(file) { return readJson(file); }
function assertAuthoritySchedule(schedule) {
  const manifestResult = verifyManifest(schedule && schedule.manifest);
  if (!manifestResult.ok) throw new Error(`Invalid authority manifest: ${manifestResult.reason}`);
  if (typeof schedule.issuer_private_key_pem !== 'string' || !schedule.issuer_private_key_pem.includes('PRIVATE KEY')) {
    throw new Error('Authority schedule is missing issuer_private_key_pem');
  }
  if (!Array.isArray(schedule.xi_entries) || schedule.xi_entries.length !== schedule.manifest.max_rounds) {
    throw new Error('Authority schedule must contain every xi entry');
  }
  const seen = new Set();
  for (let index = 0; index < schedule.xi_entries.length; index++) {
    const xi = normalizeField(schedule.xi_entries[index], `xi_entries[${index}]`);
    if (seen.has(xi)) throw new Error('Authority schedule contains duplicate xi entries');
    seen.add(xi);
  }
  const levels = buildTree(schedule.xi_entries, schedule.manifest.schedule_id);
  if (levels.at(-1)[0].toString('hex') !== schedule.manifest.merkle_root_hex) {
    throw new Error('Authority xi entries do not match the signed manifest Merkle root');
  }
  const probe = 'V5.2-UPLOAD-BOUND-AUTHORITY-KEY-CHECK';
  if (!verify(probe, sign(probe, schedule.issuer_private_key_pem), schedule.manifest.issuer_public_key_pem)) {
    throw new Error('Authority private key does not match the manifest issuer public key');
  }
  return schedule;
}
function assertServerState(serverState) {
  if (!serverState || serverState.format !== SERVER_STATE_FORMAT) {
    throw new Error('Server state has an invalid format');
  }
  const manifestResult = verifyManifest(serverState.manifest);
  if (!manifestResult.ok) throw new Error(`Invalid server-state manifest: ${manifestResult.reason}`);
  const manifest = serverState.manifest;
  if (manifest.version < 3) throw new Error('Server-owned state requires manifest version 3');
  if (typeof serverState.server_state_publisher_private_key_pem !== 'string' ||
      !serverState.server_state_publisher_private_key_pem.includes('PRIVATE KEY')) {
    throw new Error('Server state is missing its publisher private key');
  }
  if (!Array.isArray(serverState.xi_entries) || serverState.xi_entries.length !== manifest.max_rounds) {
    throw new Error('Server state must contain every committed xi entry');
  }
  const seen = new Set();
  for (let index = 0; index < serverState.xi_entries.length; index++) {
    const xi = normalizeField(serverState.xi_entries[index], `server xi_entries[${index}]`);
    if (seen.has(xi)) throw new Error('Server state contains duplicate xi entries');
    seen.add(xi);
  }
  const levels = buildTree(serverState.xi_entries, manifest.schedule_id);
  if (levels.at(-1)[0].toString('hex') !== manifest.merkle_root_hex) {
    throw new Error('Server xi entries do not match the signed manifest Merkle root');
  }
  const probe = 'V5.2-UPLOAD-BOUND-SERVER-STATE-KEY-CHECK';
  if (!verify(probe, sign(probe, serverState.server_state_publisher_private_key_pem), manifest.server_state_publisher_public_key_pem)) {
    throw new Error('Server publisher private key does not match the authenticated public key');
  }
  return serverState;
}
function loadServerState(file) { return assertServerState(readJson(file)); }
function publicScheduleFromAuthority(schedule) {
  assertAuthoritySchedule(schedule);
  const manifest = JSON.parse(JSON.stringify(schedule.manifest));
  const result = {
    format: manifest.version >= 3 ? PUBLIC_SCHEDULE_FORMAT : LEGACY_PUBLIC_SCHEDULE_FORMAT,
    schedule_id: manifest.schedule_id,
    max_rounds: manifest.max_rounds,
    blacklist_window: manifest.blacklist_window,
    merkle_root_hex: manifest.merkle_root_hex,
    issuer_key_id: manifest.issuer_key_id,
    issuer_public_key_pem: manifest.issuer_public_key_pem,
    manifest,
  };
  if (manifest.version >= 3) {
    result.server_state_publisher_key_id = manifest.server_state_publisher_key_id;
    result.server_state_publisher_public_key_pem = manifest.server_state_publisher_public_key_pem;
  }
  return result;
}
function validatePublicSchedule(publicSchedule) {
  try {
    if (!publicSchedule || typeof publicSchedule !== 'object' || Array.isArray(publicSchedule)) return { ok: false, reason: 'bad_public_schedule_object' };
    if (![LEGACY_PUBLIC_SCHEDULE_FORMAT, PUBLIC_SCHEDULE_FORMAT].includes(publicSchedule.format)) return { ok: false, reason: 'bad_public_schedule_format' };
    if (Object.prototype.hasOwnProperty.call(publicSchedule, 'issuer_private_key_pem')) return { ok: false, reason: 'public_schedule_contains_private_key' };
    if (Object.prototype.hasOwnProperty.call(publicSchedule, 'xi_entries')) return { ok: false, reason: 'public_schedule_contains_full_xi_entries' };
    const manifestResult = verifyManifest(publicSchedule.manifest);
    if (!manifestResult.ok) return { ok: false, reason: `manifest_${manifestResult.reason}` };
    const manifest = publicSchedule.manifest;
    const mirrors = {
      schedule_id: manifest.schedule_id,
      max_rounds: manifest.max_rounds,
      blacklist_window: manifest.blacklist_window,
      merkle_root_hex: manifest.merkle_root_hex,
      issuer_key_id: manifest.issuer_key_id,
      issuer_public_key_pem: manifest.issuer_public_key_pem,
    };
    if (manifest.version >= 3) {
      if (publicSchedule.format !== PUBLIC_SCHEDULE_FORMAT) return { ok: false, reason: 'server_owned_schedule_requires_v2_public_format' };
      mirrors.server_state_publisher_key_id = manifest.server_state_publisher_key_id;
      mirrors.server_state_publisher_public_key_pem = manifest.server_state_publisher_public_key_pem;
    } else if (publicSchedule.format !== LEGACY_PUBLIC_SCHEDULE_FORMAT) {
      return { ok: false, reason: 'legacy_manifest_requires_v1_public_format' };
    }
    for (const [key, expected] of Object.entries(mirrors)) {
      if (canonicalJson(publicSchedule[key]) !== canonicalJson(expected)) return { ok: false, reason: `public_schedule_${key}_mismatch` };
    }
    return { ok: true, reason: 'ok', schedule_id: manifest.schedule_id, manifest };
  } catch (error) {
    return { ok: false, reason: String(error.message || error) };
  }
}
function loadPublicSchedule(file) {
  const publicSchedule = readJson(file);
  const result = validatePublicSchedule(publicSchedule);
  if (!result.ok) throw new Error(`Invalid public schedule: ${result.reason}`);
  return publicSchedule;
}
function publicScheduleMatchesState(publicSchedule, state, expected = null) {
  const publicResult = validatePublicSchedule(publicSchedule);
  if (!publicResult.ok) return publicResult;
  if (!state || !state.round_bundle || canonicalJson(state.round_bundle.manifest) !== canonicalJson(publicSchedule.manifest)) {
    return { ok: false, reason: 'public_schedule_round_state_manifest_mismatch' };
  }
  if (expected !== null) {
    const stateResult = validateAdmissionState(state, expected);
    if (!stateResult.ok) return { ok: false, reason: `state_${stateResult.reason}` };
  } else {
    const bundleResult = verifyRoundBundle(state.round_bundle);
    if (!bundleResult.ok) return { ok: false, reason: `round_bundle_${bundleResult.reason}` };
  }
  return { ok: true, reason: 'ok' };
}
function containsPrivateScheduleMaterial(value) {
  if (Array.isArray(value)) return value.some(containsPrivateScheduleMaterial);
  if (!value || typeof value !== 'object') return false;
  for (const [key, child] of Object.entries(value)) {
    if (key === 'issuer_private_key_pem' || key === 'server_state_publisher_private_key_pem' || key === 'xi_entries') return true;
    if (containsPrivateScheduleMaterial(child)) return true;
  }
  return false;
}
function publishPublicRoundState({ authoritySchedule = null, publicSchedule, state, expected }) {
  if (authoritySchedule !== null) assertAuthoritySchedule(authoritySchedule);
  const publicResult = validatePublicSchedule(publicSchedule);
  if (!publicResult.ok) throw new Error(`Invalid public schedule: ${publicResult.reason}`);
  if (authoritySchedule !== null && canonicalJson(authoritySchedule.manifest) !== canonicalJson(publicSchedule.manifest)) {
    throw new Error('Authority and public schedule manifests differ');
  }
  const matchResult = publicScheduleMatchesState(publicSchedule, state, expected);
  if (!matchResult.ok) throw new Error(`Public round state rejected: ${matchResult.reason}`);
  if (containsPrivateScheduleMaterial(state) || containsPrivateScheduleMaterial(expected)) {
    throw new Error('Public round publication contains authority-private schedule material');
  }
  return {
    state: JSON.parse(JSON.stringify(state)),
    expected: JSON.parse(JSON.stringify(expected)),
  };
}
function verifyManifest(manifest) {
  try {
    if (!manifest || manifest.protocol_version !== PROTOCOL_VERSION || ![2, 3].includes(manifest.version)) return { ok: false, reason: 'bad_manifest_version' };
    if (manifest.issuer_key_id !== keyId(manifest.issuer_public_key_pem)) return { ok: false, reason: 'manifest_key_id_mismatch' };
    if (manifest.version >= 3) {
      if (manifest.server_state_publisher_key_id !== keyId(manifest.server_state_publisher_public_key_pem)) {
        return { ok: false, reason: 'server_state_publisher_key_id_mismatch' };
      }
      if (manifest.server_state_publisher_key_id === manifest.issuer_key_id) {
        return { ok: false, reason: 'issuer_and_server_state_keys_must_be_distinct' };
      }
    }
    const raw = { ...manifest };
    const signature = raw.manifest_signature_b64;
    delete raw.manifest_signature_b64;
    if (!verify(manifestPayload(raw), signature, manifest.issuer_public_key_pem)) return { ok: false, reason: 'bad_manifest_signature' };
    if (!Number.isInteger(manifest.max_rounds) || manifest.max_rounds < 2 || !Number.isInteger(manifest.blacklist_window) || manifest.blacklist_window < 1) return { ok: false, reason: 'bad_manifest_bounds' };
    return { ok: true, reason: 'ok' };
  } catch (error) {
    return { ok: false, reason: String(error.message || error) };
  }
}

function issueRegistrationCertificate(schedule, {
  registrationEpoch,
  registrationRoot,
  validFromRound,
  validUntilRound,
  enrollmentPolicyVersion = 'enrollment-policy-v1',
}) {
  const manifestResult = verifyManifest(schedule.manifest);
  if (!manifestResult.ok) throw new Error(`Invalid schedule manifest: ${manifestResult.reason}`);
  if (!Number.isInteger(registrationEpoch) || registrationEpoch < 1) throw new Error('registrationEpoch must be >= 1');
  const root = normalizeField(registrationRoot, 'registrationRoot');
  if (!Number.isInteger(validFromRound) || !Number.isInteger(validUntilRound) || validFromRound < 1 || validUntilRound < validFromRound || validUntilRound > schedule.manifest.max_rounds) {
    throw new Error('invalid registration certificate validity interval');
  }
  const certificate = {
    protocol_version: PROTOCOL_VERSION,
    schedule_id: schedule.manifest.schedule_id,
    registration_epoch: registrationEpoch,
    registration_root: root,
    issuer_key_id: schedule.manifest.issuer_key_id,
    valid_from_round: validFromRound,
    valid_until_round: validUntilRound,
    enrollment_policy_version: String(enrollmentPolicyVersion),
  };
  return { ...certificate, signature_b64: sign(registrationCertificatePayload(certificate), schedule.issuer_private_key_pem) };
}
function verifyRegistrationCertificate(certificate, manifest, roundId = null) {
  try {
    const manifestResult = verifyManifest(manifest);
    if (!manifestResult.ok) return { ok: false, reason: `manifest_${manifestResult.reason}` };
    if (!certificate || certificate.protocol_version !== PROTOCOL_VERSION || String(certificate.schedule_id) !== String(manifest.schedule_id)) return { ok: false, reason: 'registration_certificate_schedule_mismatch' };
    if (certificate.issuer_key_id !== manifest.issuer_key_id) return { ok: false, reason: 'registration_certificate_issuer_mismatch' };
    if (!Number.isInteger(certificate.registration_epoch) || certificate.registration_epoch < 1) return { ok: false, reason: 'bad_registration_epoch' };
    if (!isFieldDecimal(certificate.registration_root)) return { ok: false, reason: 'bad_registration_root' };
    if (!Number.isInteger(certificate.valid_from_round) || !Number.isInteger(certificate.valid_until_round) || certificate.valid_from_round < 1 || certificate.valid_until_round < certificate.valid_from_round || certificate.valid_until_round > manifest.max_rounds) return { ok: false, reason: 'bad_registration_certificate_window' };
    const raw = { ...certificate };
    const signature = raw.signature_b64;
    delete raw.signature_b64;
    if (!verify(registrationCertificatePayload(raw), signature, manifest.issuer_public_key_pem)) return { ok: false, reason: 'bad_registration_certificate_signature' };
    if (roundId !== null && (roundId < certificate.valid_from_round || roundId > certificate.valid_until_round)) return { ok: false, reason: 'registration_certificate_not_valid_for_round' };
    return { ok: true, reason: 'ok', certificate_hash: registrationCertificateHash(certificate) };
  } catch (error) {
    return { ok: false, reason: String(error.message || error) };
  }
}

function compareRecords(left, right) {
  const sourceCmp = Number(left.source_round_id) - Number(right.source_round_id);
  if (sourceCmp !== 0) return sourceCmp;
  const a = BigInt(left.old_nym);
  const b = BigInt(right.old_nym);
  return a < b ? -1 : a > b ? 1 : 0;
}
function dynamicPublisherKeyId(manifest) {
  return manifest.version >= 3 ? manifest.server_state_publisher_key_id : manifest.issuer_key_id;
}
function dynamicPublisherPublicKey(manifest) {
  return manifest.version >= 3 ? manifest.server_state_publisher_public_key_pem : manifest.issuer_public_key_pem;
}
function assertDynamicPublisherState(publisherState) {
  const manifest = publisherState && publisherState.manifest;
  if (manifest && manifest.version >= 3) return assertServerState(publisherState);
  return assertAuthoritySchedule(publisherState);
}
function dynamicPublisherPrivateKey(publisherState) {
  const verified = assertDynamicPublisherState(publisherState);
  return verified.manifest.version >= 3
    ? verified.server_state_publisher_private_key_pem
    : verified.issuer_private_key_pem;
}
function validateSnapshotShape(snapshot, manifest) {
  if (!snapshot || snapshot.protocol_version !== PROTOCOL_VERSION || String(snapshot.schedule_id) !== String(manifest.schedule_id)) return { ok: false, reason: 'snapshot_schedule_mismatch' };
  if (snapshot.publisher_key_id !== dynamicPublisherKeyId(manifest)) return { ok: false, reason: 'snapshot_publisher_mismatch' };
  if (!Number.isInteger(snapshot.snapshot_version) || snapshot.snapshot_version < 1) return { ok: false, reason: 'bad_snapshot_version' };
  if (!Number.isInteger(snapshot.as_of_round) || snapshot.as_of_round < 1 || snapshot.as_of_round > manifest.max_rounds) return { ok: false, reason: 'bad_snapshot_round' };
  if (!isFieldDecimal(snapshot.previous_snapshot_root) && snapshot.previous_snapshot_root !== GENESIS_SNAPSHOT_ROOT) return { ok: false, reason: 'bad_previous_snapshot_root' };
  if (!Array.isArray(snapshot.history_round_ids) || !Array.isArray(snapshot.records) || !Number.isInteger(snapshot.active_bucket_count)) return { ok: false, reason: 'bad_snapshot_arrays' };
  if (snapshot.active_bucket_count !== snapshot.history_round_ids.length || snapshot.active_bucket_count < 0) return { ok: false, reason: 'snapshot_bucket_count_mismatch' };
  const history = snapshot.history_round_ids;
  const historySet = new Set();
  for (let i = 0; i < history.length; i++) {
    const round = history[i];
    if (!Number.isInteger(round) || round < 1 || round >= snapshot.as_of_round || snapshot.as_of_round - round > manifest.blacklist_window) return { ok: false, reason: `snapshot_history_outside_window_${i}` };
    if (i > 0 && history[i - 1] >= round) return { ok: false, reason: 'snapshot_history_not_canonical' };
    historySet.add(round);
  }
  if (snapshot.records.length === 0 && history.length !== 0) return { ok: false, reason: 'empty_snapshot_declares_history' };
  if (snapshot.records.length > 0 && history.length === 0) return { ok: false, reason: 'snapshot_records_without_history' };
  const seenByRound = new Map(history.map(round => [round, 0]));
  for (let i = 0; i < snapshot.records.length; i++) {
    const record = snapshot.records[i];
    if (!record || !Number.isInteger(record.source_round_id) || !historySet.has(record.source_round_id) || !isFieldDecimal(record.old_nym)) return { ok: false, reason: `bad_snapshot_record_${i}` };
    if (i > 0 && compareRecords(snapshot.records[i - 1], record) >= 0) return { ok: false, reason: 'snapshot_records_not_strictly_canonical' };
    seenByRound.set(record.source_round_id, seenByRound.get(record.source_round_id) + 1);
  }
  if ([...seenByRound.values()].some(count => count === 0)) return { ok: false, reason: 'declared_history_bucket_is_empty' };
  return { ok: true, reason: 'ok', B: snapshot.records.length, U: snapshot.active_bucket_count };
}
function issueSnapshot(publisherState, {
  snapshotVersion,
  asOfRound,
  previousSnapshotRoot = GENESIS_SNAPSHOT_ROOT,
  historyRoundIds,
  records,
}) {
  const verifiedPublisher = assertDynamicPublisherState(publisherState);
  const manifest = verifiedPublisher.manifest;
  const manifestResult = verifyManifest(manifest);
  if (!manifestResult.ok) throw new Error(`Invalid schedule manifest: ${manifestResult.reason}`);
  const snapshot = {
    protocol_version: PROTOCOL_VERSION,
    schedule_id: manifest.schedule_id,
    snapshot_version: snapshotVersion,
    as_of_round: asOfRound,
    previous_snapshot_root: String(previousSnapshotRoot),
    history_round_ids: [...historyRoundIds],
    records: records.map(record => ({ source_round_id: Number(record.source_round_id), old_nym: String(record.old_nym) })),
    active_bucket_count: historyRoundIds.length,
    publisher_key_id: dynamicPublisherKeyId(manifest),
  };
  const shape = validateSnapshotShape(snapshot, manifest);
  if (!shape.ok) throw new Error(`Invalid snapshot: ${shape.reason}`);
  const root = snapshotRoot(snapshot);
  return { ...snapshot, snapshot_root: root, signature_b64: sign(snapshotPayload(snapshot), dynamicPublisherPrivateKey(verifiedPublisher)) };
}
function verifySnapshot(snapshot, manifest) {
  try {
    const manifestResult = verifyManifest(manifest);
    if (!manifestResult.ok) return { ok: false, reason: `manifest_${manifestResult.reason}` };
    const shape = validateSnapshotShape(snapshot, manifest);
    if (!shape.ok) return shape;
    if (String(snapshot.snapshot_root) !== snapshotRoot(snapshot)) return { ok: false, reason: 'snapshot_root_mismatch' };
    if (!verify(snapshotPayload(snapshot), snapshot.signature_b64, dynamicPublisherPublicKey(manifest))) return { ok: false, reason: 'bad_snapshot_signature' };
    return { ok: true, reason: 'ok', B: shape.B, U: shape.U };
  } catch (error) {
    return { ok: false, reason: String(error.message || error) };
  }
}

function issueRoundBundle(publisherState, {
  roundId,
  modelHash,
  registrationCertificate,
  snapshot,
  circuitProfileId = 'pi_admit_v5_2_upload_bound_u{U}_b{B}',
}) {
  const verifiedPublisher = assertDynamicPublisherState(publisherState);
  const manifest = verifiedPublisher.manifest;
  const manifestResult = verifyManifest(manifest);
  if (!manifestResult.ok) throw new Error(`Invalid schedule manifest: ${manifestResult.reason}`);
  if (!Number.isInteger(roundId) || roundId < 1 || roundId > manifest.max_rounds) throw new Error('roundId outside schedule');
  const certResult = verifyRegistrationCertificate(registrationCertificate, manifest, roundId);
  if (!certResult.ok) throw new Error(`Invalid registration certificate: ${certResult.reason}`);
  const snapshotResult = verifySnapshot(snapshot, manifest);
  if (!snapshotResult.ok) throw new Error(`Invalid snapshot: ${snapshotResult.reason}`);
  if (snapshot.as_of_round !== roundId) throw new Error('snapshot as_of_round must equal roundId');
  const levels = buildTree(verifiedPublisher.xi_entries, manifest.schedule_id);
  const currentEntry = { round_id: roundId, xi: verifiedPublisher.xi_entries[roundId - 1], merkle_path: merklePath(levels, roundId) };
  const historyEntries = snapshot.history_round_ids.map(round => ({ round_id: round, xi: verifiedPublisher.xi_entries[round - 1], merkle_path: merklePath(levels, round) }));
  const statement = {
    protocol_version: PROTOCOL_VERSION,
    schedule_id: manifest.schedule_id,
    round_id: roundId,
    xi_current: currentEntry.xi,
    history_round_ids: [...snapshot.history_round_ids],
    xi_history: historyEntries.map(entry => entry.xi),
    model_hash: normalizeField(modelHash, 'modelHash'),
    registration_epoch: registrationCertificate.registration_epoch,
    registration_root: registrationCertificate.registration_root,
    registration_certificate_hash: certResult.certificate_hash,
    snapshot_version: snapshot.snapshot_version,
    previous_snapshot_root: snapshot.previous_snapshot_root,
    snapshot_root: snapshot.snapshot_root,
    active_bucket_count: snapshot.active_bucket_count,
    circuit_profile_id: String(circuitProfileId),
  };
  return {
    manifest,
    current_entry: currentEntry,
    history_entries: historyEntries,
    statement,
    statement_signature_b64: sign(roundPayload(statement), dynamicPublisherPrivateKey(verifiedPublisher)),
  };
}
function verifyRoundBundle(bundle) {
  try {
    if (!bundle || !bundle.manifest || !bundle.statement) return { ok: false, reason: 'malformed_round_bundle' };
    const manifest = bundle.manifest;
    const manifestResult = verifyManifest(manifest);
    if (!manifestResult.ok) return { ok: false, reason: `manifest_${manifestResult.reason}` };
    const statement = bundle.statement;
    if (statement.protocol_version !== PROTOCOL_VERSION || String(statement.schedule_id) !== String(manifest.schedule_id)) return { ok: false, reason: 'round_bundle_schedule_mismatch' };
    if (!Number.isInteger(statement.round_id) || statement.round_id < 1 || statement.round_id > manifest.max_rounds) return { ok: false, reason: 'bad_round_id' };
    if (!isFieldDecimal(statement.xi_current) || !isFieldDecimal(statement.model_hash) || !isFieldDecimal(statement.registration_root) || !isFieldDecimal(statement.snapshot_root)) return { ok: false, reason: 'bad_round_bundle_field' };
    if (!Number.isInteger(statement.registration_epoch) || statement.registration_epoch < 1 || !Number.isInteger(statement.snapshot_version) || statement.snapshot_version < 1 || !Number.isInteger(statement.active_bucket_count) || statement.active_bucket_count < 0) return { ok: false, reason: 'bad_round_bundle_counter' };
    if (!Array.isArray(statement.history_round_ids) || !Array.isArray(statement.xi_history) || !Array.isArray(bundle.history_entries) || statement.active_bucket_count !== statement.history_round_ids.length || statement.active_bucket_count !== statement.xi_history.length || statement.active_bucket_count !== bundle.history_entries.length) return { ok: false, reason: 'round_bundle_bucket_count_mismatch' };
    if (!bundle.current_entry || bundle.current_entry.round_id !== statement.round_id || bundle.current_entry.xi !== statement.xi_current || !verifyEntry(manifest, bundle.current_entry)) return { ok: false, reason: 'bad_current_schedule_entry' };
    for (let i = 0; i < bundle.history_entries.length; i++) {
      const entry = bundle.history_entries[i];
      if (entry.round_id !== statement.history_round_ids[i] || entry.xi !== statement.xi_history[i] || !verifyEntry(manifest, entry)) return { ok: false, reason: `bad_history_schedule_entry_${i}` };
      if (entry.round_id >= statement.round_id || statement.round_id - entry.round_id > manifest.blacklist_window) return { ok: false, reason: `history_outside_window_${i}` };
      if (i > 0 && statement.history_round_ids[i - 1] >= entry.round_id) return { ok: false, reason: 'history_not_canonical' };
    }
    if (!verify(roundPayload(statement), bundle.statement_signature_b64, dynamicPublisherPublicKey(manifest))) return { ok: false, reason: 'bad_round_bundle_signature' };
    return { ok: true, reason: 'ok' };
  } catch (error) {
    return { ok: false, reason: String(error.message || error) };
  }
}

function expectedContextFromState(state) {
  const statement = state.round_bundle.statement;
  return {
    protocol_version: PROTOCOL_VERSION,
    schedule_id: statement.schedule_id,
    round_id: statement.round_id,
    model_hash: statement.model_hash,
    registration_epoch: statement.registration_epoch,
    registration_root: statement.registration_root,
    registration_certificate_hash: statement.registration_certificate_hash,
    snapshot_version: statement.snapshot_version,
    previous_snapshot_root: statement.previous_snapshot_root,
    snapshot_root: statement.snapshot_root,
    active_bucket_count: statement.active_bucket_count,
    circuit_profile_id: statement.circuit_profile_id,
  };
}
function verifyExpectedContext(statement, expected) {
  if (!expected || typeof expected !== 'object') return { ok: false, reason: 'missing_expected_context' };
  const requiredFields = [
    'protocol_version', 'schedule_id', 'round_id', 'model_hash',
    'registration_epoch', 'registration_root', 'registration_certificate_hash',
    'snapshot_version', 'previous_snapshot_root', 'snapshot_root',
    'active_bucket_count', 'circuit_profile_id',
  ];
  for (const field of requiredFields) {
    if (expected[field] === undefined) return { ok: false, reason: `missing_expected_${field}` };
    if (String(expected[field]) !== String(statement[field])) return { ok: false, reason: `${field}_policy_mismatch` };
  }
  return { ok: true, reason: 'ok' };
}
function snapshotToCircuitArrays(snapshot) {
  const historyIndex = new Map(snapshot.history_round_ids.map((round, index) => [round, index]));
  return {
    blacklist_nyms: snapshot.records.map(record => String(record.old_nym)),
    blacklist_bucket_indices: snapshot.records.map(record => String(historyIndex.get(record.source_round_id))),
  };
}
function validateAdmissionState(state, expected) {
  try {
    if (!state || typeof state !== 'object') return { ok: false, reason: 'bad_state_object' };
    const bundleResult = verifyRoundBundle(state.round_bundle);
    if (!bundleResult.ok) return { ok: false, reason: `round_bundle_${bundleResult.reason}` };
    const manifest = state.round_bundle.manifest;
    const statement = state.round_bundle.statement;
    const certResult = verifyRegistrationCertificate(state.registration_certificate, manifest, statement.round_id);
    if (!certResult.ok) return { ok: false, reason: `registration_certificate_${certResult.reason}` };
    const snapshotResult = verifySnapshot(state.snapshot, manifest);
    if (!snapshotResult.ok) return { ok: false, reason: `snapshot_${snapshotResult.reason}` };
    if (state.snapshot.as_of_round !== statement.round_id) return { ok: false, reason: 'snapshot_round_bundle_round_mismatch' };
    if (String(state.registration_certificate.registration_root) !== String(statement.registration_root) || state.registration_certificate.registration_epoch !== statement.registration_epoch || certResult.certificate_hash !== statement.registration_certificate_hash) return { ok: false, reason: 'registration_certificate_round_bundle_mismatch' };
    if (state.snapshot.snapshot_version !== statement.snapshot_version || String(state.snapshot.previous_snapshot_root) !== String(statement.previous_snapshot_root) || String(state.snapshot.snapshot_root) !== String(statement.snapshot_root) || state.snapshot.active_bucket_count !== statement.active_bucket_count || canonicalJson(state.snapshot.history_round_ids) !== canonicalJson(statement.history_round_ids)) return { ok: false, reason: 'snapshot_round_bundle_mismatch' };
    const expectedResult = verifyExpectedContext(statement, expected);
    if (!expectedResult.ok) return expectedResult;
    return { ok: true, reason: 'ok', B: snapshotResult.B, U: snapshotResult.U, expected_context: expectedContextFromState(state) };
  } catch (error) {
    return { ok: false, reason: String(error.message || error) };
  }
}
function publicVectorFromValidatedState(state, nymCurrent) {
  const nym = normalizeField(nymCurrent, 'nymCurrent');
  const statement = state.round_bundle.statement;
  const arrays = snapshotToCircuitArrays(state.snapshot);
  return [
    statement.registration_root,
    statement.xi_current,
    nym,
    ...statement.xi_history.map(String),
    ...arrays.blacklist_nyms,
    ...arrays.blacklist_bucket_indices,
  ];
}
function publicVector(state, expected, nymCurrent) {
  const result = validateAdmissionState(state, expected);
  if (!result.ok) throw new Error(`State rejected: ${result.reason}`);
  return publicVectorFromValidatedState(state, nymCurrent);
}

module.exports = {
  FIELD_MODULUS,
  PROTOCOL_VERSION,
  GENESIS_SNAPSHOT_ROOT,
  PUBLIC_SCHEDULE_FORMAT,
  LEGACY_PUBLIC_SCHEDULE_FORMAT,
  SERVER_STATE_FORMAT,
  canonicalJson,
  sign,
  verify,
  snapshotPayload,
  snapshotRoot,
  hashToField,
  normalizeField,
  readJson,
  writeJson,
  bootstrapSchedule,
  loadSchedule,
  assertAuthoritySchedule,
  loadServerState,
  assertServerState,
  publicScheduleFromAuthority,
  validatePublicSchedule,
  loadPublicSchedule,
  publicScheduleMatchesState,
  containsPrivateScheduleMaterial,
  publishPublicRoundState,
  verifyManifest,
  issueRegistrationCertificate,
  verifyRegistrationCertificate,
  registrationCertificateHash,
  compareRecords,
  issueSnapshot,
  verifySnapshot,
  dynamicPublisherKeyId,
  dynamicPublisherPublicKey,
  snapshotToCircuitArrays,
  issueRoundBundle,
  verifyRoundBundle,
  expectedContextFromState,
  verifyExpectedContext,
  validateAdmissionState,
  publicVectorFromValidatedState,
  publicVector,
};

if (require.main === module) {
  try {
    const command = required('--command');
    if (command === 'bootstrap') {
      const out = required('--out');
      const schedule = bootstrapSchedule({
        out,
        serverStateOut: arg('--server-state-out'),
        maxRounds: Number(arg('--max-rounds', '16')),
        window: Number(arg('--window', '7')),
        scheduleId: arg('--schedule-id', '90012026'),
      });
      const publicOut = arg('--public-out');
      if (publicOut !== null) writeJson(publicOut, publicScheduleFromAuthority(schedule));
      console.log(JSON.stringify({
        out,
        public_out: publicOut,
        server_state_out: arg('--server-state-out'),
        schedule_id: schedule.manifest.schedule_id,
        manifest_version: schedule.manifest.version,
        issuer_key_id: schedule.manifest.issuer_key_id,
        server_state_publisher_key_id: schedule.manifest.server_state_publisher_key_id || null,
      }, null, 2));
    } else if (command === 'publish-public-schedule') {
      const schedule = assertAuthoritySchedule(loadSchedule(required('--schedule-secret')));
      const out = required('--out');
      writeJson(out, publicScheduleFromAuthority(schedule));
      console.log(JSON.stringify({ out, schedule_id: schedule.manifest.schedule_id, private_material_exported: false }, null, 2));
    } else if (command === 'validate-public-schedule') {
      const result = validatePublicSchedule(readJson(required('--public-schedule')));
      console.log(JSON.stringify(result, null, 2));
      process.exit(result.ok ? 0 : 2);
    } else if (command === 'publish-round-state') {
      const scheduleSecretPath = arg('--schedule-secret');
      const authoritySchedule = scheduleSecretPath === null ? null : assertAuthoritySchedule(loadSchedule(scheduleSecretPath));
      const publicSchedule = loadPublicSchedule(required('--public-schedule'));
      const publication = publishPublicRoundState({
        authoritySchedule,
        publicSchedule,
        state: readJson(required('--state')),
        expected: readJson(required('--expected')),
      });
      const out = required('--out');
      const expectedOut = required('--expected-out');
      writeJson(out, publication.state);
      writeJson(expectedOut, publication.expected);
      console.log(JSON.stringify({
        out,
        expected_out: expectedOut,
        round_id: publication.state.round_bundle.statement.round_id,
        private_material_exported: false,
      }, null, 2));
    } else if (command === 'validate-state') {
      const state = readJson(required('--state'));
      const expected = readJson(required('--expected'));
      const result = validateAdmissionState(state, expected);
      console.log(JSON.stringify(result, null, 2));
      process.exit(result.ok ? 0 : 2);
    } else if (command === 'write-public') {
      const values = publicVector(readJson(required('--state')), readJson(required('--expected')), required('--nym-current'));
      const out = required('--out');
      writeJson(out, values);
      console.log(JSON.stringify({ out, public_values_count: values.length }, null, 2));
    } else {
      throw new Error(`Unknown --command ${command}`);
    }
  } catch (error) {
    console.error(error.stack || error);
    process.exit(1);
  }
}
