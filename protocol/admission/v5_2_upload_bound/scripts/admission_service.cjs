/*
 * V5.2 local single-host admission service.
 *
 * The server never accepts client-supplied public inputs or a client-declared
 * update digest. It authenticates round state, canonicalizes the packet it
 * actually received, rebuilds every public value, verifies Groth16 externally,
 * and only then commits the same-round replay key.
 */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const {
  canonicalJson, normalizeField, readJson, writeJson,
  validateAdmissionState, publicVector, publicVectorFromValidatedState,
  loadPublicSchedule, publicScheduleMatchesState,
} = require('./schedule_tools.cjs');
const {
  buildUploadStatement,
  buildOpaUploadStatement,
  buildOpaUploadStatementFromDigest,
  opaPacketArtifacts,
} = require('./upload_binding_tools.cjs');

function arg(name, fallback = null) {
  const i = process.argv.indexOf(name);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : fallback;
}
function required(name) {
  const value = arg(name);
  if (value === null) throw new Error(`Missing ${name}`);
  return value;
}
function ledgerKey(state, nymCurrent) {
  const s = state.round_bundle.statement;
  const material = canonicalJson({ schedule_id: s.schedule_id, round_id: s.round_id, nym_current: normalizeField(nymCurrent, 'nymCurrent') });
  return crypto.createHash('sha256').update('V5.2-UPLOAD-BOUND-LEDGER|').update(material).digest('hex');
}
function loadLedger(ledgerPath) {
  if (!fs.existsSync(ledgerPath)) return { version: 2, entries: {} };
  const payload = readJson(ledgerPath);
  if (!payload || payload.version !== 2 || !payload.entries || typeof payload.entries !== 'object' || Array.isArray(payload.entries)) {
    throw new Error('Malformed v5.2 replay ledger');
  }
  return payload;
}
function atomicWriteJson(file, value) {
  return atomicWriteJsonMeasured(file, value).timings_ns;
}
function atomicWriteJsonMeasured(file, value) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const temp = `${file}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  const serializeStarted = process.hrtime.bigint();
  const serialized = `${JSON.stringify(value, null, 2)}\n`;
  const serializeNs = process.hrtime.bigint() - serializeStarted;
  const writeStarted = process.hrtime.bigint();
  fs.writeFileSync(temp, serialized, { mode: 0o600 });
  const writeNs = process.hrtime.bigint() - writeStarted;
  const renameStarted = process.hrtime.bigint();
  fs.renameSync(temp, file);
  const renameNs = process.hrtime.bigint() - renameStarted;
  return {
    bytes: Buffer.byteLength(serialized),
    timings_ns: {
      json_serialize_ns: Number(serializeNs),
      file_write_ns: Number(writeNs),
      atomic_rename_ns: Number(renameNs),
    },
  };
}
function acquireLock(lockPath, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  while (true) {
    try {
      const fd = fs.openSync(lockPath, 'wx', 0o600);
      fs.writeFileSync(fd, `${process.pid}\n`);
      return fd;
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      if (Date.now() >= deadline) throw new Error(`Timed out acquiring ledger lock: ${lockPath}`);
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25);
    }
  }
}
function releaseLock(fd, lockPath) {
  try { fs.closeSync(fd); } finally { try { fs.unlinkSync(lockPath); } catch (_) {} }
}

/*
 * Canonical packet validation/digest adapter shared by the Phase 1A tests and
 * the OPA-aware preparePublic path below.
 */
function prepareOpaPacketForAdmission({ opaPacket }) {
  try {
    const packetArtifacts = opaPacketArtifacts(opaPacket);
    return {
      ok: true,
      reason: 'ok',
      normalized_packet: packetArtifacts.normalized_packet,
      canonical_packet: packetArtifacts.canonical_packet,
      update_digest: packetArtifacts.digest,
    };
  } catch (error) {
    return { ok: false, reason: `opa_packet_${String(error.message || error)}` };
  }
}

async function preparePublic({ state, expected, nymCurrent, maskedUpdate, opaPacket, publicSchedule = null }) {
  if (publicSchedule !== null) {
    const match = publicScheduleMatchesState(publicSchedule, state, expected);
    if (!match.ok) return { ok: false, reason: `trusted_public_schedule_${match.reason}` };
  }
  const result = validateAdmissionState(state, expected);
  if (!result.ok) return { ok: false, reason: result.reason };
  return preparePublicFromValidatedState({ state, expectedContext: result.expected_context, nymCurrent, maskedUpdate, opaPacket });
}

async function preparePublicFromValidatedState({ state, expectedContext, nymCurrent, maskedUpdate, opaPacket, opaPacketDigest, opaRoundContext, publicVectorStatic = null, timingsNs = null }) {
  try {
    let started = process.hrtime.bigint();
    const hasMaskedUpdate = maskedUpdate !== undefined && maskedUpdate !== null;
    const hasOpaPacket = opaPacket !== undefined && opaPacket !== null;
    const hasOpaDigest = opaPacketDigest !== undefined && opaPacketDigest !== null;
    if (Number(hasMaskedUpdate) + Number(hasOpaPacket) + Number(hasOpaDigest) !== 1) {
      throw new Error('provide exactly one of maskedUpdate, opaPacket, or server packet digest');
    }
    const nym = normalizeField(nymCurrent, 'nymCurrent');
    if (timingsNs) timingsNs.prepare_schema_and_nym_check_core_ns = Number(process.hrtime.bigint() - started);
    started = process.hrtime.bigint();
    const uploadStatement = hasOpaDigest
      ? await buildOpaUploadStatementFromDigest({
        expectedContext,
        nymCurrent: nym,
        opaPacketDigest,
        opaRoundContext,
        timingsNs,
      })
      : hasOpaPacket
      ? await buildOpaUploadStatement({
        expectedContext,
        nymCurrent: nym,
        opaPacket,
        timingsNs,
      })
      : await buildUploadStatement({
        expectedContext,
        nymCurrent: nym,
        maskedUpdate,
      });
    if (timingsNs) timingsNs.upload_statement_total_core_ns = Number(process.hrtime.bigint() - started);
    started = process.hrtime.bigint();
    const basePublicValues = publicVectorStatic === null
      ? publicVectorFromValidatedState(state, nym)
      : [...publicVectorStatic.prefix, nym, ...publicVectorStatic.suffix];
    const publicValues = [
      ...basePublicValues,
      uploadStatement.context_digest,
      uploadStatement.update_digest,
      uploadStatement.upload_binding,
    ];
    if (timingsNs) timingsNs.public_vector_construction_core_ns = Number(process.hrtime.bigint() - started);
    started = process.hrtime.bigint();
    const key = ledgerKey(state, nym);
    if (timingsNs) timingsNs.replay_key_construction_core_ns = Number(process.hrtime.bigint() - started);
    return {
      ok: true,
      reason: 'ok',
      packet_kind: hasOpaPacket || hasOpaDigest ? 'canonical-opa-packet-v1' : 'synthetic-masked-update',
      public_values: publicValues,
      upload_statement: uploadStatement,
      ledger_key: key,
    };
  } catch (error) {
    return { ok: false, reason: `received_packet_${String(error.message || error)}` };
  }
}

async function commitAcceptedProof({ state, expected, nymCurrent, maskedUpdate, opaPacket, publicSchedule = null, ledgerPath }) {
  const prepared = await preparePublic({ state, expected, nymCurrent, maskedUpdate, opaPacket, publicSchedule });
  if (!prepared.ok) return prepared;
  return commitPreparedProof({ state, nymCurrent, prepared, ledgerPath });
}

function commitPreparedProof({ state, nymCurrent, prepared, ledgerPath, timingsNs = null }) {
  if (!prepared || prepared.ok !== true || !prepared.ledger_key || !prepared.upload_statement) {
    throw new Error('commitPreparedProof requires a successful preparePublic result');
  }
  const key = prepared.ledger_key;
  const lockPath = `${ledgerPath}.lock`;
  const fd = acquireLock(lockPath);
  try {
    let started = process.hrtime.bigint();
    const ledger = loadLedger(ledgerPath);
    if (timingsNs) timingsNs.replay_ledger_load_core_ns = Number(process.hrtime.bigint() - started);
    started = process.hrtime.bigint();
    if (ledger.entries[key]) return { ok: false, reason: 'duplicate_submission', ledger_key: key };
    const s = state.round_bundle.statement;
    ledger.entries[key] = {
      schedule_id: s.schedule_id,
      round_id: s.round_id,
      nym_current: normalizeField(nymCurrent, 'nymCurrent'),
      registration_epoch: s.registration_epoch,
      snapshot_version: s.snapshot_version,
      snapshot_root: s.snapshot_root,
      context_digest: prepared.upload_statement.context_digest,
      update_digest: prepared.upload_statement.update_digest,
      upload_binding: prepared.upload_statement.upload_binding,
      committed_at_unix_ms: Date.now(),
    };
    if (timingsNs) timingsNs.replay_logic_core_ns = Number(process.hrtime.bigint() - started);
    started = process.hrtime.bigint();
    const persisted = atomicWriteJsonMeasured(ledgerPath, ledger);
    if (timingsNs) timingsNs.replay_persistence_core_ns = Number(process.hrtime.bigint() - started);
    return { ok: true, reason: 'accepted_and_committed', ledger_key: key, persistence: persisted };
  } finally {
    releaseLock(fd, lockPath);
  }
}

if (require.main === module) {
  (async () => {
    try {
      const command = required('--command');
      const state = readJson(required('--state'));
      const expected = readJson(required('--expected'));
      const nymCurrent = required('--nym-current');
      const maskedUpdatePath = arg('--masked-update');
      const opaPacketPath = arg('--opa-packet');
      if ((maskedUpdatePath === null) === (opaPacketPath === null)) {
        throw new Error('Provide exactly one of --masked-update or --opa-packet');
      }
      const maskedUpdate = maskedUpdatePath === null ? undefined : readJson(maskedUpdatePath);
      const opaPacket = opaPacketPath === null ? undefined : readJson(opaPacketPath);
      const publicSchedulePath = arg('--public-schedule');
      const publicSchedule = publicSchedulePath === null ? null : loadPublicSchedule(publicSchedulePath);
      if (command === 'prepare-public') {
        const result = await preparePublic({ state, expected, nymCurrent, maskedUpdate, opaPacket, publicSchedule });
        if (result.ok) {
          const out = required('--out');
          writeJson(out, result.public_values);
          delete result.public_values;
          delete result.upload_statement.normalized_packet;
          result.out = out;
        }
        console.log(JSON.stringify(result, null, 2));
        process.exit(result.ok ? 0 : 2);
      }
      if (command === 'commit-accepted-proof') {
        const result = await commitAcceptedProof({
          state, expected, nymCurrent, maskedUpdate, opaPacket, publicSchedule, ledgerPath: required('--ledger'),
        });
        console.log(JSON.stringify(result, null, 2));
        process.exit(result.ok ? 0 : 2);
      }
      throw new Error(`Unknown --command ${command}`);
    } catch (error) {
      console.error(error.stack || error);
      process.exit(1);
    }
  })();
}

module.exports = {
  atomicWriteJson,
  atomicWriteJsonMeasured,
  ledgerKey,
  loadLedger,
  prepareOpaPacketForAdmission,
  preparePublic,
  preparePublicFromValidatedState,
  commitPreparedProof,
  commitAcceptedProof,
};
