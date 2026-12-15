/* Builds deterministic test fixtures for v5.2 upload-bound admission. */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { buildPoseidon } = require('circomlibjs');
const {
  FIELD_MODULUS, hashToField, loadSchedule, loadServerState,
  issueRegistrationCertificate, issueSnapshot, verifySnapshot, issueRoundBundle,
  expectedContextFromState, readJson, writeJson, validateAdmissionState,
  loadPublicSchedule, publicScheduleMatchesState, containsPrivateScheduleMaterial,
} = require('./schedule_tools.cjs');
const {
  DEFAULT_ENCODING_VERSION, DEFAULT_MASKING_SCHEME_ID,
  buildUploadStatement, buildOpaUploadStatement,
} = require('./upload_binding_tools.cjs');

const DOMAIN_REG = 101n;
const DOMAIN_NYM = 102n;
const REGISTRATION_FIXTURE_DOMAIN = 'AEGIS-E1-E4-REGISTRATION-FIXTURE-V1';
const PADDING_LEAF = 0n;

function arg(name, fallback = null) {
  const i = process.argv.indexOf(name);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : fallback;
}
function required(name) {
  const value = arg(name);
  if (value === null) throw new Error(`Missing ${name}`);
  return value;
}
function positiveInt(value, name) {
  const n = Number(value);
  if (!Number.isInteger(n) || n < 1) throw new Error(`${name} must be a positive integer`);
  return n;
}
function nonNegativeInt(value, name) {
  const n = Number(value);
  if (!Number.isInteger(n) || n < 0) throw new Error(`${name} must be a non-negative integer`);
  return n;
}
function parseRounds(text) {
  const values = String(text).split(',').filter(Boolean).map(Number);
  if (values.some(value => !Number.isInteger(value) || value < 1)) throw new Error('--history-rounds must be comma-separated positive integers');
  for (let i = 1; i < values.length; i++) if (values[i - 1] >= values[i]) throw new Error('--history-rounds must be strictly increasing');
  return values;
}
function deriveFixtureScalar(masterSeed, clientIndex, label) {
  const digest = crypto.createHash('sha256')
    .update(REGISTRATION_FIXTURE_DOMAIN, 'utf8')
    .update('\0', 'utf8')
    .update(String(masterSeed), 'utf8')
    .update('\0', 'utf8')
    .update(String(clientIndex), 'ascii')
    .update('\0', 'utf8')
    .update(label, 'ascii')
    .digest('hex');
  return (BigInt(`0x${digest}`) % (FIELD_MODULUS - 1n)) + 1n;
}
function deterministicClients(count, masterSeed) {
  return Array.from({ length: count }, (_, clientIndex) => ({
    s: deriveFixtureScalar(masterSeed, clientIndex, 'registration-secret'),
    r: deriveFixtureScalar(masterSeed, clientIndex, 'registration-randomness'),
  }));
}
function mod(x) {
  const value = x % FIELD_MODULUS;
  return value >= 0n ? value : value + FIELD_MODULUS;
}
function modPow(base, exponent) {
  let b = mod(base), e = exponent, result = 1n;
  while (e > 0n) {
    if (e & 1n) result = mod(result * b);
    b = mod(b * b);
    e >>= 1n;
  }
  return result;
}
function inverse(value) {
  const x = mod(value);
  return x === 0n ? 0n : modPow(x, FIELD_MODULUS - 2n);
}
function merklePath(levels, index, depth) {
  const siblings = [];
  let position = index;
  for (let i = 0; i < depth; i++) {
    siblings.push(levels[i][position ^ 1]);
    position = Math.floor(position / 2);
  }
  return siblings;
}
function merklePathIndices(index, depth) {
  const indices = [];
  let position = index;
  for (let i = 0; i < depth; i++) {
    indices.push(String(position & 1));
    position = Math.floor(position / 2);
  }
  return indices;
}
function packetFor(label, vectorDimension = 8) {
  return {
    packet_version: 1,
    encoding_version: DEFAULT_ENCODING_VERSION,
    masking_scheme_id: DEFAULT_MASKING_SCHEME_ID,
    vector_dimension: vectorDimension,
    quantization_scale: '1000000',
    values: Array.from({ length: vectorDimension }, (_, index) => hashToField(`masked-update:${label}:${index}`).toString()),
  };
}

async function main() {
  const scheduleSecretPath = arg('--schedule-secret');
  const serverStatePath = arg('--server-state');
  const publicStatePath = arg('--public-state');
  const publicExpectedPath = arg('--expected-context');
  const publicSchedulePath = arg('--public-schedule');
  if ((scheduleSecretPath === null) === (publicStatePath === null)) {
    throw new Error('Provide exactly one of --schedule-secret (authority fixture mode) or --public-state (client mode)');
  }
  const publicClientMode = publicStatePath !== null;
  if (publicClientMode && publicExpectedPath === null) throw new Error('--public-state requires --expected-context');
  const out = required('--out');
  const stateOut = required('--state-out');
  const expectedOut = required('--expected-out');
  const clientUpdateOut = required('--client-update-out');
  const serverUpdateOut = required('--server-update-out');
  const publicState = publicClientMode ? readJson(publicStatePath) : null;
  const publicExpected = publicClientMode ? readJson(publicExpectedPath) : null;
  if (publicClientMode) {
    if (containsPrivateScheduleMaterial(publicState) || containsPrivateScheduleMaterial(publicExpected)) {
      throw new Error('Public client input contains authority-private schedule material');
    }
    const validation = validateAdmissionState(publicState, publicExpected);
    if (!validation.ok) throw new Error(`Public client state rejected: ${validation.reason}`);
    if (publicSchedulePath !== null) {
      const match = publicScheduleMatchesState(loadPublicSchedule(publicSchedulePath), publicState, publicExpected);
      if (!match.ok) throw new Error(`Public schedule rejected for client state: ${match.reason}`);
    }
  }
  const publicStatement = publicClientMode ? publicState.round_bundle.statement : null;
  const publicSnapshot = publicClientMode ? publicState.snapshot : null;
  const slots = nonNegativeInt(arg('--slots', publicClientMode ? String(publicSnapshot.records.length) : '4'), '--slots');
  const activeBuckets = nonNegativeInt(arg('--active-buckets', publicClientMode ? String(publicSnapshot.active_bucket_count) : '2'), '--active-buckets');
  const currentRound = positiveInt(arg('--round', publicClientMode ? String(publicStatement.round_id) : '8'), '--round');
  const historyRoundIds = parseRounds(arg('--history-rounds', publicClientMode ? publicSnapshot.history_round_ids.join(',') : ''));
  const mode = arg('--mode', 'valid');
  const revokedBucket = Number(arg('--revoked-bucket', '0'));
  const modelTag = arg('--model-tag', 'v5.2-upload-bound-model');
  const snapshotVersion = positiveInt(arg('--snapshot-version', '1'), '--snapshot-version');
  const previousSnapshotRoot = arg('--previous-snapshot-root', '0');
  const registrationEpoch = positiveInt(arg('--registration-epoch', '1'), '--registration-epoch');
  const certificateValidUntil = positiveInt(arg('--certificate-valid-until', '16'), '--certificate-valid-until');
  const updateLabel = arg('--update-label', `round-${currentRound}-update`);
  const opaPacketPath = arg('--opa-packet');
  const externalSnapshotPath = arg('--snapshot');
  const targetIndex = Number(arg('--target-index', '0'));
  const registrationDepth = positiveInt(arg('--registration-depth', '3'), '--registration-depth');
  const registeredClientCount = positiveInt(arg('--registered-client-count', '4'), '--registered-client-count');
  const registrationMasterSeed = arg('--registration-master-seed');
  const registrationAuditOut = arg('--registration-audit-out');
  const batchWitnessDir = arg('--batch-witness-dir');
  const registrationSetAuditOut = arg('--registration-set-audit-out');
  if (registrationDepth > 20) throw new Error('--registration-depth must be <= 20');
  const registrationCapacity = 2 ** registrationDepth;

  if (publicClientMode && mode !== 'valid') throw new Error('Public client mode accepts authenticated state and supports valid witness construction only');
  if (publicClientMode && externalSnapshotPath !== null) throw new Error('Public client mode obtains the snapshot from --public-state');
  if (historyRoundIds.length !== activeBuckets) throw new Error('--active-buckets must equal history count');
  if (activeBuckets > slots) throw new Error('U cannot exceed B');
  if (activeBuckets > 0 && (!Number.isInteger(revokedBucket) || revokedBucket < 0 || revokedBucket >= activeBuckets)) throw new Error('--revoked-bucket outside U');
  if (activeBuckets === 0 && ['revoked', 'forged-snapshot'].includes(mode)) throw new Error(`${mode} mode requires a non-empty blacklist`);
  if (!['valid', 'revoked', 'forged-snapshot', 'forged-update'].includes(mode)) throw new Error(`Unknown mode ${mode}`);
  if (opaPacketPath && mode === 'forged-update') throw new Error('real OPA packet mode does not synthesize forged-update; mutate the server-received packet in the integration test');
  if (batchWitnessDir !== null && mode !== 'valid') throw new Error('--batch-witness-dir supports valid mode only');
  if (registeredClientCount > registrationCapacity) throw new Error(`--registered-client-count must be <= ${registrationCapacity}`);
  if (!Number.isInteger(targetIndex) || targetIndex < 0 || targetIndex >= registeredClientCount) {
    throw new Error(`--target-index must be in [0, ${registeredClientCount - 1}]`);
  }

  const schedule = publicClientMode ? null : loadSchedule(scheduleSecretPath);
  const publisherState = publicClientMode
    ? null
    : schedule.manifest.version >= 3
      ? loadServerState(serverStatePath === null ? required('--server-state') : serverStatePath)
      : schedule;
  if (!publicClientMode && JSON.stringify(publisherState.manifest) !== JSON.stringify(schedule.manifest)) {
    throw new Error('Authority schedule and server publisher state manifests differ');
  }
  if (publicClientMode) {
    if (currentRound !== publicStatement.round_id) throw new Error('--round does not match public round state');
    if (slots !== publicSnapshot.records.length || activeBuckets !== publicSnapshot.active_bucket_count) throw new Error('Public state B/U does not match requested fixture profile');
    if (JSON.stringify(historyRoundIds) !== JSON.stringify(publicSnapshot.history_round_ids)) throw new Error('Public state history does not match requested history rounds');
  } else if (currentRound > schedule.manifest.max_rounds) {
    throw new Error('--round outside schedule');
  }
  let suppliedSnapshot = publicClientMode ? publicSnapshot : null;
  if (!publicClientMode && externalSnapshotPath) {
    suppliedSnapshot = readJson(externalSnapshotPath);
    const verified = verifySnapshot(suppliedSnapshot, schedule.manifest);
    if (!verified.ok) throw new Error(`External snapshot rejected: ${verified.reason}`);
    if (suppliedSnapshot.as_of_round !== currentRound) throw new Error('External snapshot as_of_round must equal --round');
    if (suppliedSnapshot.records.length !== slots || suppliedSnapshot.active_bucket_count !== activeBuckets) throw new Error('External snapshot B/U does not match --slots/--active-buckets');
    if (JSON.stringify(suppliedSnapshot.history_round_ids) !== JSON.stringify(historyRoundIds)) throw new Error('External snapshot history does not match --history-rounds');
    if (mode !== 'valid') throw new Error('External snapshot fixtures currently support valid mode only');
  }
  const poseidon = await buildPoseidon();
  const F = poseidon.F;
  const H = (a, b) => F.toObject(poseidon([BigInt(a), BigInt(b)]));
  const stringify = value => value.toString();
  const legacyClients = [
    { s: 123456789012345678901234567890123456789n, r: 654321987654321987654321987654321987654321n },
    { s: 222222222222222222222222222222222222222n, r: 333333333333333333333333333333333333333n },
    { s: 444444444444444444444444444444444444444n, r: 555555555555555555555555555555555555555n },
    { s: 777777777777777777777777777777777777777n, r: 888888888888888888888888888888888888888n },
  ];
  if (registrationMasterSeed === null && registeredClientCount !== legacyClients.length) {
    throw new Error('--registration-master-seed is required when changing the legacy four-client fixture size');
  }
  const clients = registrationMasterSeed === null
    ? legacyClients
    : deterministicClients(registeredClientCount, registrationMasterSeed);
  const target = clients[targetIndex];
  const key = secret => H(DOMAIN_NYM, secret);
  const nym = (client, xi) => H(key(client.s), xi);
  const identityCommitment = client => H(DOMAIN_REG, client.s);
  const leaf = client => H(identityCommitment(client), client.r);
  const xiHistory = publicClientMode
    ? publicStatement.xi_history.map(value => BigInt(value))
    : historyRoundIds.map(round => BigInt(schedule.xi_entries[round - 1]));
  const xiCurrent = publicClientMode
    ? BigInt(publicStatement.xi_current)
    : BigInt(schedule.xi_entries[currentRound - 1]);

  const genuineRecords = suppliedSnapshot
    ? suppliedSnapshot.records.map(record => ({ ...record }))
    : [];
  if (!suppliedSnapshot) for (let j = 0; j < slots; j++) {
      const bucket = j % activeBuckets;
      const oldSecret = 1000000000000000000000000000000000000000n + 1000003n * BigInt(j + 1);
      genuineRecords.push({ source_round_id: historyRoundIds[bucket], old_nym: stringify(nym({ s: oldSecret, r: 0n }, xiHistory[bucket])) });
    }
  if (!suppliedSnapshot && (mode === 'revoked' || mode === 'forged-snapshot')) {
    const targetRound = historyRoundIds[revokedBucket];
    const hit = genuineRecords.findIndex(record => record.source_round_id === targetRound);
    genuineRecords[hit] = { source_round_id: targetRound, old_nym: stringify(nym(target, xiHistory[revokedBucket])) };
  }
  genuineRecords.sort((a, b) => a.source_round_id - b.source_round_id || (BigInt(a.old_nym) < BigInt(b.old_nym) ? -1 : BigInt(a.old_nym) > BigInt(b.old_nym) ? 1 : 0));

  const leaves = clients.map(leaf);
  if (new Set(leaves.map(stringify)).size !== clients.length) throw new Error('derived registration leaves are not unique');
  if (leaves.some(value => value === PADDING_LEAF)) throw new Error('padding leaf collides with a real registration leaf');
  while (leaves.length < registrationCapacity) leaves.push(PADDING_LEAF);
  const levels = [leaves.slice()];
  let level = leaves.slice();
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(H(level[i], level[i + 1]));
    levels.push(next.slice());
    level = next;
  }
  const registrationRoot = stringify(levels[registrationDepth][0]);
  let certificate;
  let snapshot;
  let bundle;
  let state;
  let expected;
  if (publicClientMode) {
    if (registrationRoot !== String(publicStatement.registration_root)) throw new Error('Client registration tree does not match authenticated public state');
    certificate = publicState.registration_certificate;
    snapshot = publicState.snapshot;
    bundle = publicState.round_bundle;
    state = publicState;
    expected = publicExpected;
  } else {
    certificate = issueRegistrationCertificate(schedule, {
      registrationEpoch,
      registrationRoot,
      validFromRound: 1,
      validUntilRound: certificateValidUntil,
      enrollmentPolicyVersion: 'enrollment-policy-v1',
    });
    snapshot = suppliedSnapshot || issueSnapshot(publisherState, {
      snapshotVersion,
      asOfRound: currentRound,
      previousSnapshotRoot,
      historyRoundIds,
      records: genuineRecords,
    });
    const modelHash = hashToField(`model:${modelTag}`).toString();
    bundle = issueRoundBundle(publisherState, {
      roundId: currentRound,
      modelHash,
      registrationCertificate: certificate,
      snapshot,
      circuitProfileId: `pi_admit_v5_2_upload_bound${registrationDepth === 3 ? '' : `_d${registrationDepth}`}_u${activeBuckets}_b${slots}`,
    });
    state = { version: schedule.manifest.version >= 3 ? 3 : 2, registration_certificate: certificate, snapshot, round_bundle: bundle };
    expected = expectedContextFromState(state);
  }
  writeJson(stateOut, state);
  writeJson(expectedOut, expected);

  let clientRecords = genuineRecords.map(record => ({ ...record }));
  if (mode === 'forged-snapshot') {
    const targetRound = historyRoundIds[revokedBucket];
    const revokedTargetNym = stringify(nym(target, xiHistory[revokedBucket]));
    const hit = clientRecords.findIndex(record => record.source_round_id === targetRound && record.old_nym === revokedTargetNym);
    if (hit < 0) throw new Error('Could not locate the revoked target record in forged-snapshot mode');
    clientRecords[hit] = {
      source_round_id: targetRound,
      old_nym: stringify(nym({ s: 999999999999999999999999999999999999999n, r: 0n }, xiHistory[revokedBucket])),
    };
    clientRecords.sort((a, b) => a.source_round_id - b.source_round_id || (BigInt(a.old_nym) < BigInt(b.old_nym) ? -1 : BigInt(a.old_nym) > BigInt(b.old_nym) ? 1 : 0));
  }

  let serverPacket;
  let clientPacket;
  if (opaPacketPath) {
    serverPacket = readJson(opaPacketPath);
    clientPacket = serverPacket;
  } else {
    serverPacket = packetFor(updateLabel);
    clientPacket = mode === 'forged-update'
      ? { ...serverPacket, values: [...serverPacket.values] }
      : serverPacket;
    if (mode === 'forged-update') {
      clientPacket.values[0] = hashToField(`client-forged-update:${updateLabel}`).toString();
    }
  }
  writeJson(serverUpdateOut, serverPacket);
  writeJson(clientUpdateOut, clientPacket);

  const historyIndex = new Map(historyRoundIds.map((round, index) => [round, index]));
  const buildTargetMaterial = async selectedIndex => {
    const selectedTarget = clients[selectedIndex];
    let product = 1n;
    for (const record of clientRecords) {
      const bucket = historyIndex.get(record.source_round_id);
      product = mod(product * mod(nym(selectedTarget, xiHistory[bucket]) - BigInt(record.old_nym)));
    }
    const currentNym = stringify(nym(selectedTarget, xiCurrent));
    const uploadStatement = opaPacketPath
      ? await buildOpaUploadStatement({
        expectedContext: expected,
        nymCurrent: currentNym,
        opaPacket: clientPacket,
      })
      : await buildUploadStatement({
        expectedContext: expected,
        nymCurrent: currentNym,
        maskedUpdate: clientPacket,
      });
    const reconstructedPath = merklePath(levels, selectedIndex, registrationDepth);
    let reconstructed = leaves[selectedIndex];
    for (let depth = 0; depth < registrationDepth; depth++) {
      reconstructed = ((selectedIndex >> depth) & 1) === 0
        ? H(reconstructed, reconstructedPath[depth])
        : H(reconstructedPath[depth], reconstructed);
    }
    if (stringify(reconstructed) !== registrationRoot) throw new Error('target Merkle path does not reconstruct registration root');
    const input = {
      s_i: stringify(selectedTarget.s),
      r_i: stringify(selectedTarget.r),
      registration_path_elements: reconstructedPath.map(stringify),
      registration_path_indices: merklePathIndices(selectedIndex, registrationDepth),
      nonzero_product_inverse: stringify(inverse(product)),
      registration_root: registrationRoot,
      xi_current: stringify(xiCurrent),
      nym_current: currentNym,
      xi_history: xiHistory.map(stringify),
      blacklist_nyms: clientRecords.map(record => record.old_nym),
      blacklist_bucket_indices: clientRecords.map(record => String(historyIndex.get(record.source_round_id))),
      context_digest: uploadStatement.context_digest,
      update_digest: uploadStatement.update_digest,
      upload_binding: uploadStatement.upload_binding,
    };
    const audit = {
      schema: 'AegisE1E4RegistrationFixtureAuditV1',
      derivation_domain: REGISTRATION_FIXTURE_DOMAIN,
      registered_client_count: registeredClientCount,
      registration_depth: registrationDepth,
      registration_capacity: registrationCapacity,
      padding_leaf: stringify(PADDING_LEAF),
      padding_leaf_count: registrationCapacity - registeredClientCount,
      target_index: selectedIndex,
      registration_secret_digest: crypto.createHash('sha256').update(stringify(selectedTarget.s), 'ascii').digest('hex'),
      registration_identity_commitment: stringify(identityCommitment(selectedTarget)),
      registration_leaf: stringify(leaves[selectedIndex]),
      registration_path_elements: reconstructedPath.map(stringify),
      registration_path_indices: merklePathIndices(selectedIndex, registrationDepth),
      registration_root: registrationRoot,
      path_reconstructs_root: true,
    };
    return { input, audit };
  };

  const targetMaterial = await buildTargetMaterial(targetIndex);
  const input = targetMaterial.input;
  if (registrationAuditOut !== null) writeJson(registrationAuditOut, targetMaterial.audit);

  if (batchWitnessDir !== null) {
    const setAudit = [];
    for (let selectedIndex = 0; selectedIndex < registeredClientCount; selectedIndex++) {
      const material = selectedIndex === targetIndex ? targetMaterial : await buildTargetMaterial(selectedIndex);
      const witnessPath = path.join(batchWitnessDir, `client_${selectedIndex}`, 'witness_input.json');
      const witnessText = `${JSON.stringify(material.input, null, 2)}\n`;
      fs.mkdirSync(path.dirname(witnessPath), { recursive: true });
      fs.writeFileSync(witnessPath, witnessText);
      const pathPayload = JSON.stringify({
        elements: material.audit.registration_path_elements,
        indices: material.audit.registration_path_indices,
      });
      setAudit.push({
        client_id: `client_${selectedIndex}`,
        target_index: selectedIndex,
        registration_secret_digest: material.audit.registration_secret_digest,
        identity_commitment_digest: crypto.createHash('sha256').update(material.audit.registration_identity_commitment, 'ascii').digest('hex'),
        leaf_digest: crypto.createHash('sha256').update(material.audit.registration_leaf, 'ascii').digest('hex'),
        merkle_path_digest: crypto.createHash('sha256').update(pathPayload, 'utf8').digest('hex'),
        path_index_digest: crypto.createHash('sha256').update(JSON.stringify(material.audit.registration_path_indices), 'utf8').digest('hex'),
        registration_root_digest: crypto.createHash('sha256').update(material.audit.registration_root, 'ascii').digest('hex'),
        nym_digest: crypto.createHash('sha256').update(material.input.nym_current, 'ascii').digest('hex'),
        witness_input_digest: crypto.createHash('sha256').update(witnessText, 'utf8').digest('hex'),
        path_reconstructs_root: material.audit.path_reconstructs_root,
      });
    }
    if (registrationSetAuditOut !== null) {
      writeJson(registrationSetAuditOut, {
        schema: 'AegisRegistrationSetCapacityAuditV1',
        registration_depth: registrationDepth,
        registration_capacity: registrationCapacity,
        registered_client_count: registeredClientCount,
        padding_leaf_count: registrationCapacity - registeredClientCount,
        padding_targeted: false,
        clients: setAudit,
      });
    }
  }
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, `${JSON.stringify(input, null, 2)}\n`);
  console.log(JSON.stringify({
    out, stateOut, expectedOut, clientUpdateOut, serverUpdateOut,
    B: slots, U: activeBuckets, round: currentRound, mode, target_index: targetIndex, nym_current: input.nym_current,
    registered_client_count: registeredClientCount, registration_depth: registrationDepth, registration_capacity: registrationCapacity,
    padding_leaf: stringify(PADDING_LEAF), padding_leaf_count: registrationCapacity - registeredClientCount,
    packet_kind: opaPacketPath ? 'canonical-opa-packet-v1' : 'synthetic-masked-update',
    context_digest: input.context_digest, update_digest: input.update_digest,
  }, null, 2));
}
main().catch(error => { console.error(error.stack || error); process.exit(1); });
