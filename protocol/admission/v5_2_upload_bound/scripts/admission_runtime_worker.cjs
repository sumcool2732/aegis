/* Persistent NDJSON runtime for Phase 3.5 performance de-noising. */
const crypto = require('crypto');
const fs = require('fs');
const readline = require('readline');
const {
  assertAuthoritySchedule,
  canonicalJson,
  containsPrivateScheduleMaterial,
  loadPublicSchedule,
  loadSchedule,
  loadServerState,
  publicScheduleMatchesState,
  sign,
  snapshotPayload,
  snapshotRoot,
  snapshotToCircuitArrays,
  validateAdmissionState,
  verify,
} = require('./schedule_tools.cjs');
const {
  OPA_PACKET_DIGEST_DOMAIN,
  normalizeOpaPacket,
  opaPacketDigestFromCanonical,
} = require('./upload_binding_tools.cjs');
const {
  atomicWriteJsonMeasured,
  commitPreparedProof,
  preparePublicFromValidatedState,
} = require('./admission_service.cjs');
const {
  buildNextSnapshot,
  buildNonmembershipWitnessPublicState,
  precheckClient,
  precheckClientPublicState,
  precheckClientTrustedSnapshot,
  verifyTrustedSnapshot,
} = require('./blacklist_snapshot_tools.cjs');

// Authority schedules are retained for registration issuance and legacy v2
// compatibility. Version 3 dynamic transitions use serverStates instead.
const schedules = new Map();
const serverStates = new Map();
const publicSchedules = new Map();
const states = new Map();
const snapshots = new Map();
const prepared = new Map();

function nsSince(started) { return Number(process.hrtime.bigint() - started); }
function digestObject(domain, value) {
  return crypto.createHash('sha256').update(domain).update(canonicalJson(value)).digest('hex');
}
function staticPublicVectorMaterial(state) {
  const statement = state.round_bundle.statement;
  const arrays = snapshotToCircuitArrays(state.snapshot);
  return {
    prefix: [String(statement.registration_root), String(statement.xi_current)],
    suffix: [
      ...statement.xi_history.map(String),
      ...arrays.blacklist_nyms,
      ...arrays.blacklist_bucket_indices,
    ],
  };
}
function scheduleKey(schedule) {
  const manifest = schedule.manifest;
  return [
    manifest.schedule_id,
    manifest.merkle_root_hex,
    manifest.blacklist_window,
    digestObject('PHASE3.5-SCHEDULE|', manifest),
  ].join(':');
}
function publicScheduleKey(publicSchedule) {
  return [
    publicSchedule.schedule_id,
    publicSchedule.merkle_root_hex,
    publicSchedule.issuer_key_id,
    digestObject('PHASE3.5-PUBLIC-SCHEDULE|', publicSchedule),
  ].join(':');
}
function serverStateKey(serverState) {
  const manifest = serverState.manifest;
  return [
    manifest.schedule_id,
    manifest.server_state_publisher_key_id,
    digestObject('PHASE3.5-SERVER-STATE|', manifest),
  ].join(':');
}
function stateKey(state, expected) {
  const statement = state.round_bundle.statement;
  const B = state.snapshot.records.length;
  const U = state.snapshot.active_bucket_count;
  return [
    statement.schedule_id,
    statement.round_id,
    statement.snapshot_root,
    B,
    U,
    statement.circuit_profile_id,
    digestObject('PHASE3.5-STATE|', { state, expected }),
  ].join(':');
}
function snapshotKey(schedule, snapshot) {
  return [
    schedule.manifest.schedule_id,
    snapshot.as_of_round,
    snapshot.snapshot_root,
    snapshot.records.length,
    snapshot.active_bucket_count,
  ].join(':');
}
function requireSchedule(key) {
  const schedule = schedules.get(String(key));
  if (!schedule) throw new Error('unknown schedule_key');
  return schedule;
}
function requireServerState(key) {
  const serverState = serverStates.get(String(key));
  if (!serverState) throw new Error('unknown server_state_key');
  return serverState;
}
function requireDynamicPublisher(payload) {
  if (payload.server_state_key) return requireServerState(payload.server_state_key);
  return requireSchedule(payload.schedule_key);
}
function requireState(key) {
  const cached = states.get(String(key));
  if (!cached) throw new Error('unknown state_key');
  return cached;
}
function capPreparedCache() {
  while (prepared.size > 512) prepared.delete(prepared.keys().next().value);
}

async function dispatch(operation, payload, detail) {
  if (operation === 'health') {
    return {
      pid: process.pid,
      node: process.version,
      protocol: 'admission-runtime-worker-ndjson-v1',
      cached_authority_schedules: schedules.size,
      cached_server_states: serverStates.size,
      cached_public_schedules: publicSchedules.size,
      cached_states: states.size,
    };
  }
  if (operation === 'load_schedule' || operation === 'load_authority_schedule') {
    const readStarted = process.hrtime.bigint();
    const schedule = assertAuthoritySchedule(payload.schedule_path ? loadSchedule(payload.schedule_path) : payload.schedule);
    detail.schedule_load_ns = nsSince(readStarted);
    const key = scheduleKey(schedule);
    schedules.set(key, schedule);
    return {
      schedule_key: key,
      schedule_id: schedule.manifest.schedule_id,
      access_class: 'authority-private',
      legacy_alias_used: operation === 'load_schedule',
    };
  }
  if (operation === 'load_public_schedule') {
    const readStarted = process.hrtime.bigint();
    const publicSchedule = payload.public_schedule_path
      ? loadPublicSchedule(payload.public_schedule_path)
      : payload.public_schedule;
    detail.public_schedule_load_ns = nsSince(readStarted);
    if (!publicSchedule || !publicSchedule.manifest) throw new Error('malformed public schedule');
    const key = publicScheduleKey(publicSchedule);
    publicSchedules.set(key, publicSchedule);
    return { public_schedule_key: key, schedule_id: publicSchedule.schedule_id, access_class: 'public' };
  }
  if (operation === 'load_server_state') {
    const readStarted = process.hrtime.bigint();
    const serverState = payload.server_state_path
      ? loadServerState(payload.server_state_path)
      : payload.server_state;
    detail.server_state_load_ns = nsSince(readStarted);
    const key = serverStateKey(serverState);
    serverStates.set(key, serverState);
    return {
      server_state_key: key,
      schedule_id: serverState.manifest.schedule_id,
      access_class: 'server-private',
    };
  }
  if (operation === 'register_snapshot') {
    const publisherState = requireDynamicPublisher(payload);
    const verifyStarted = process.hrtime.bigint();
    const verification = verifyTrustedSnapshot(publisherState, payload.snapshot);
    detail.ed25519_snapshot_verify_and_root_ns = nsSince(verifyStarted);
    const key = snapshotKey(publisherState, payload.snapshot);
    snapshots.set(key, {
      schedule_key: payload.schedule_key || null,
      server_state_key: payload.server_state_key || null,
      snapshot: payload.snapshot,
    });
    return { snapshot_key: key, verification };
  }
  if (operation === 'snapshot_crypto_primitives') {
    const publisherState = requireDynamicPublisher(payload);
    let started = process.hrtime.bigint();
    const canonical_payload = snapshotPayload(payload.snapshot);
    detail.snapshot_canonicalization_core_ns = nsSince(started);
    started = process.hrtime.bigint();
    const root = snapshotRoot(payload.snapshot);
    detail.snapshot_root_hash_core_ns = nsSince(started);
    started = process.hrtime.bigint();
    const signingKey = publisherState.manifest.version >= 3
      ? publisherState.server_state_publisher_private_key_pem
      : publisherState.issuer_private_key_pem;
    const verificationKey = publisherState.manifest.version >= 3
      ? publisherState.manifest.server_state_publisher_public_key_pem
      : publisherState.manifest.issuer_public_key_pem;
    const signature_b64 = sign(canonical_payload, signingKey);
    detail.ed25519_sign_core_ns = nsSince(started);
    started = process.hrtime.bigint();
    const signature_valid = verify(canonical_payload, signature_b64, verificationKey);
    detail.ed25519_verify_core_ns = nsSince(started);
    return { root, signature_b64, signature_valid };
  }
  if (operation === 'register_state' || operation === 'validate_authenticated_state') {
    if (containsPrivateScheduleMaterial(payload.state) || containsPrivateScheduleMaterial(payload.expected)) {
      throw new Error('public runtime state contains authority-private schedule material');
    }
    const validationStarted = process.hrtime.bigint();
    const validation = validateAdmissionState(payload.state, payload.expected);
    detail.authenticated_state_validation_core_ns = nsSince(validationStarted);
    if (!validation.ok) throw new Error(`authenticated state rejected: ${validation.reason}`);
    if (payload.public_schedule_key) {
      const publicSchedule = publicSchedules.get(String(payload.public_schedule_key));
      if (!publicSchedule) throw new Error('unknown public_schedule_key');
      const match = publicScheduleMatchesState(publicSchedule, payload.state, payload.expected);
      if (!match.ok) throw new Error(`public schedule/state mismatch: ${match.reason}`);
    }
    const key = stateKey(payload.state, payload.expected);
    if (operation === 'register_state') {
      states.set(key, {
        state: payload.state,
        expected: payload.expected,
        expected_context: validation.expected_context,
        public_vector_static: staticPublicVectorMaterial(payload.state),
      });
    }
    return { state_key: key, validation };
  }
  if (operation === 'normalize_opa_packet') {
    const started = process.hrtime.bigint();
    const normalized_packet = normalizeOpaPacket(payload.opa_packet);
    detail.opa_packet_normalize_core_ns = nsSince(started);
    return { normalized_packet };
  }
  if (operation === 'opa_packet_digest') {
    let started = process.hrtime.bigint();
    const normalized_packet = normalizeOpaPacket(payload.opa_packet);
    detail.opa_packet_normalize_core_ns = nsSince(started);
    started = process.hrtime.bigint();
    const canonical_packet = canonicalJson(normalized_packet);
    detail.opa_packet_canonical_json_ns = nsSince(started);
    started = process.hrtime.bigint();
    const digest = opaPacketDigestFromCanonical(canonical_packet);
    detail.opa_packet_hash_core_ns = nsSince(started);
    return {
      normalized_packet,
      canonical_packet,
      digest_input: `${OPA_PACKET_DIGEST_DOMAIN}${canonical_packet}`,
      digest,
    };
  }
  if (operation === 'blacklist_precheck') {
    if (payload.state_key) {
      const cachedState = requireState(payload.state_key);
      const started = process.hrtime.bigint();
      const result = await precheckClientPublicState({
        state: cachedState.state,
        expected: cachedState.expected,
        clientSecret: payload.client_secret,
        roundId: payload.round_id,
      });
      detail.blacklist_precheck_core_ns = nsSince(started);
      detail.public_round_state_used = true;
      return result;
    }
    const schedule = requireSchedule(payload.schedule_key);
    const cached = payload.snapshot_key ? snapshots.get(String(payload.snapshot_key)) : null;
    if (payload.snapshot_key && (!cached || cached.schedule_key !== payload.schedule_key)) throw new Error('unknown or cross-schedule snapshot_key');
    const snapshot = cached ? cached.snapshot : payload.snapshot;
    const started = process.hrtime.bigint();
    const result = cached
      ? await precheckClientTrustedSnapshot(schedule, {
        snapshot, clientSecret: payload.client_secret, roundId: payload.round_id,
      })
      : await precheckClient(schedule, {
        snapshot, clientSecret: payload.client_secret, roundId: payload.round_id,
      });
    detail.blacklist_precheck_core_ns = nsSince(started);
    detail.snapshot_verification_cached = Boolean(cached);
    detail.public_round_state_used = false;
    return result;
  }
  if (operation === 'prepare_admission_public') {
    const cached = requireState(payload.state_key);
    const hasPacket = payload.opa_packet !== undefined && payload.opa_packet !== null;
    const hasPacketPath = typeof payload.opa_packet_path === 'string' && payload.opa_packet_path.length > 0;
    const hasPacketDigest = payload.opa_packet_digest !== undefined && payload.opa_packet_digest !== null;
    if (Number(hasPacket) + Number(hasPacketPath) + Number(hasPacketDigest) !== 1) {
      throw new Error('provide exactly one OPA packet object, server-local path, or server digest');
    }
    let opaPacket = payload.opa_packet;
    if (hasPacketPath) {
      let started = process.hrtime.bigint();
      const packetBytes = fs.readFileSync(payload.opa_packet_path);
      detail.opa_packet_file_read_ns = nsSince(started);
      started = process.hrtime.bigint();
      opaPacket = JSON.parse(packetBytes);
      detail.opa_packet_file_json_parse_ns = nsSince(started);
      detail.opa_packet_file_bytes = packetBytes.length;
    }
    const started = process.hrtime.bigint();
    const result = await preparePublicFromValidatedState({
      state: cached.state,
      expectedContext: cached.expected_context,
      nymCurrent: payload.nym_current,
      opaPacket,
      opaPacketDigest: payload.opa_packet_digest,
      opaRoundContext: payload.opa_round_context,
      publicVectorStatic: cached.public_vector_static,
      timingsNs: detail,
    });
    detail.prepare_admission_public_core_ns = nsSince(started);
    if (!result.ok) throw new Error(`prepare public rejected: ${result.reason}`);
    const token = crypto.randomBytes(24).toString('hex');
    prepared.set(token, {
      prepared: result,
      state: cached.state,
      nym_current: payload.nym_current,
      state_key: payload.state_key,
    });
    capPreparedCache();
    return {
      public_values: result.public_values,
      upload_statement: {
        context_digest: result.upload_statement.context_digest,
        update_digest: result.upload_statement.update_digest,
        upload_binding: result.upload_statement.upload_binding,
      },
      ledger_key: result.ledger_key,
      prepare_token: token,
    };
  }
  if (operation === 'admission_witness_material') {
    const cached = requireState(payload.state_key);
    const started = process.hrtime.bigint();
    const result = await preparePublicFromValidatedState({
      state: cached.state,
      expectedContext: cached.expected_context,
      nymCurrent: payload.nym_current,
      opaPacket: payload.opa_packet,
      publicVectorStatic: cached.public_vector_static,
      timingsNs: detail,
    });
    if (!result.ok) throw new Error(`witness material rejected: ${result.reason}`);
    const base = payload.private_witness;
    const statement = cached.state.round_bundle.statement;
    const arrays = snapshotToCircuitArrays(cached.state.snapshot);
    const nonmembership = await buildNonmembershipWitnessPublicState({
      state: cached.state,
      expected: cached.expected,
      clientSecret: String(base.s_i),
      roundId: statement.round_id,
    });
    if (nonmembership.blocked || nonmembership.nonzero_product_inverse === null) {
      throw new Error('blacklist non-membership witness does not exist for this identity');
    }
    const witness_input = {
      s_i: String(base.s_i),
      r_i: String(base.r_i),
      registration_path_elements: base.registration_path_elements.map(String),
      registration_path_indices: base.registration_path_indices.map(String),
      nonzero_product_inverse: nonmembership.nonzero_product_inverse,
      registration_root: String(statement.registration_root),
      xi_current: String(statement.xi_current),
      nym_current: String(payload.nym_current),
      xi_history: statement.xi_history.map(String),
      blacklist_nyms: arrays.blacklist_nyms,
      blacklist_bucket_indices: arrays.blacklist_bucket_indices,
      context_digest: result.upload_statement.context_digest,
      update_digest: result.upload_statement.update_digest,
      upload_binding: result.upload_statement.upload_binding,
    };
    detail.admission_witness_material_core_ns = nsSince(started);
    return { witness_input };
  }
  if (operation === 'commit_replay') {
    const cached = prepared.get(String(payload.prepare_token));
    if (!cached) throw new Error('unknown, expired, or already-consumed prepare_token');
    prepared.delete(String(payload.prepare_token));
    const started = process.hrtime.bigint();
    const result = commitPreparedProof({
      state: cached.state,
      nymCurrent: cached.nym_current,
      prepared: cached.prepared,
      ledgerPath: payload.ledger_path,
      timingsNs: detail,
    });
    detail.replay_logic_and_persistence_core_ns = nsSince(started);
    Object.assign(detail, result.persistence ? result.persistence.timings_ns : {});
    return result;
  }
  if (operation === 'build_next_snapshot') {
    const publisherState = requireDynamicPublisher(payload);
    const cached = payload.previous_snapshot_key ? snapshots.get(String(payload.previous_snapshot_key)) : null;
    if (payload.previous_snapshot_key && (!cached ||
        (payload.server_state_key && cached.server_state_key !== payload.server_state_key) ||
        (!payload.server_state_key && cached.schedule_key !== payload.schedule_key))) {
      throw new Error('unknown or cross-schedule previous_snapshot_key');
    }
    const previousSnapshot = cached ? cached.snapshot : payload.previous_snapshot;
    let started = process.hrtime.bigint();
    const result = buildNextSnapshot(publisherState, {
      previousSnapshot,
      asOfRound: payload.as_of_round,
      violations: payload.violations || [],
    });
    detail.snapshot_transition_sign_verify_core_ns = nsSince(started);
    let persistence = null;
    if (payload.output_path) {
      started = process.hrtime.bigint();
      persistence = atomicWriteJsonMeasured(payload.output_path, result.snapshot);
      detail.snapshot_persistence_total_ns = nsSince(started);
      Object.assign(detail, persistence.timings_ns);
    }
    const key = snapshotKey(publisherState, result.snapshot);
    snapshots.set(key, {
      schedule_key: payload.schedule_key || null,
      server_state_key: payload.server_state_key || null,
      snapshot: result.snapshot,
    });
    return { snapshot: result.snapshot, transition: result.transition, snapshot_key: key, persistence };
  }
  if (operation === 'shutdown') return { shutting_down: true };
  throw new Error(`unsupported operation: ${operation}`);
}

async function main() {
  const lines = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  const writeResponse = response => new Promise((resolve, reject) => {
    process.stdout.write(`${JSON.stringify(response)}\n`, error => {
      if (error) reject(error);
      else resolve();
    });
  });
  for await (const line of lines) {
    if (!line.trim()) continue;
    let request = null;
    let parseNs = 0;
    try {
      const parseStarted = process.hrtime.bigint();
      request = JSON.parse(line);
      parseNs = nsSince(parseStarted);
      if (!request || !Number.isSafeInteger(request.request_id) || request.request_id < 1) throw new Error('request_id must be a positive safe integer');
      if (typeof request.operation !== 'string' || !request.operation) throw new Error('operation must be a non-empty string');
      const detail = {};
      const operationStarted = process.hrtime.bigint();
      const result = await dispatch(request.operation, request.payload || {}, detail);
      const operationNs = nsSince(operationStarted);
      const response = {
        request_id: request.request_id,
        ok: true,
        result,
        timings_ns: { json_parse_ns: parseNs, operation_ns: operationNs, ...detail },
      };
      const probeStarted = process.hrtime.bigint();
      JSON.stringify(response);
      response.timings_ns.response_serialize_probe_ns = nsSince(probeStarted);
      await writeResponse(response);
      if (request.operation === 'shutdown') {
        lines.close();
        process.stdin.pause();
        process.stdin.destroy();
        // stdout's callback above confirms that the final NDJSON response has
        // reached the OS.  Explicit exit is needed on Windows when the parent
        // keeps the write side of a pipe open while waiting for this process.
        process.exit(0);
      }
    } catch (error) {
      const response = {
        request_id: request && Number.isSafeInteger(request.request_id) ? request.request_id : null,
        ok: false,
        error: { name: error.name || 'Error', message: String(error.message || error) },
        timings_ns: { json_parse_ns: parseNs },
      };
      await writeResponse(response);
    }
  }
  process.stdin.destroy();
}

main().catch(error => {
  process.stderr.write(`${error.stack || error}\n`);
  process.exitCode = 1;
});
