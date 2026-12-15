pragma circom 2.0.0;

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";

/*
  V5.2: authenticated round state plus concrete update-digest binding.

  Before proving, the client verifies the signed round bundle and schedule
  paths. Before Groth16 verification, the server/committee verifies the same
  bundle, validates the complete canonical snapshot, chooses the U-specific
  verification key, and reconstructs all public values below. The client does
  not choose that public vector.

  The circuit proves the relation requiring hidden s_i plus a binding to server-reconstructed update metadata:
  registration membership, current PRF pseudonym, exact bucketed
  nonmembership, and upload-binding consistency. It intentionally does not reimplement signature checks,
  schedule paths, round-window comparisons, or bucket ordering.
*/

template MerkleInclusion(depth) {
    signal input leaf;
    signal input pathElements[depth];
    signal input pathIndices[depth];
    signal output root;

    signal current[depth + 1];
    signal left[depth];
    signal right[depth];
    component hasher[depth];

    current[0] <== leaf;
    for (var i = 0; i < depth; i++) {
        pathIndices[i] * (pathIndices[i] - 1) === 0;
        left[i] <== current[i] + pathIndices[i] * (pathElements[i] - current[i]);
        right[i] <== pathElements[i] + pathIndices[i] * (current[i] - pathElements[i]);
        hasher[i] = Poseidon(2);
        hasher[i].inputs[0] <== left[i];
        hasher[i].inputs[1] <== right[i];
        current[i + 1] <== hasher[i].out;
    }
    root <== current[depth];
}

template PiAdmitAdaptiveRoundBucketPrf(regDepth, blacklistSize, activeBucketCount) {
    // Private witness.
    signal input s_i;
    signal input r_i;
    signal input registration_path_elements[regDepth];
    signal input registration_path_indices[regDepth];
    signal input nonzero_product_inverse;

    // Public authenticated statement.  Authentication itself remains outside
    // this prototype; the verifier supplies the genuine statement.
    signal input registration_root;
    signal input xi_current;
    signal input nym_current;
    signal input xi_history[activeBucketCount];
    signal input blacklist_nyms[blacklistSize];
    signal input blacklist_bucket_indices[blacklistSize];
    // Server-reconstructed statement binding for the concrete received update.
    signal input context_digest;
    signal input update_digest;
    signal input upload_binding;

    var DOMAIN_REG = 101;
    var DOMAIN_NYM = 102;
    var DOMAIN_UPLOAD_BIND = 103;

    component regSeed = Poseidon(2);
    regSeed.inputs[0] <== DOMAIN_REG;
    regSeed.inputs[1] <== s_i;

    component regLeaf = Poseidon(2);
    regLeaf.inputs[0] <== regSeed.out;
    regLeaf.inputs[1] <== r_i;

    component registrationMembership = MerkleInclusion(regDepth);
    registrationMembership.leaf <== regLeaf.out;
    for (var i = 0; i < regDepth; i++) {
        registrationMembership.pathElements[i] <== registration_path_elements[i];
        registrationMembership.pathIndices[i] <== registration_path_indices[i];
    }
    registration_root === registrationMembership.root;

    // One secret-derived key binds registration, current nym, and every
    // historical blacklist check to the same hidden client identity.
    component prfKey = Poseidon(2);
    prfKey.inputs[0] <== DOMAIN_NYM;
    prfKey.inputs[1] <== s_i;

    component currentNym = Poseidon(2);
    currentNym.inputs[0] <== prfKey.out;
    currentNym.inputs[1] <== xi_current;
    nym_current === currentNym.out;

    // The client-side proof is bound to a server-reconstructed digest of the
    // authenticated admission context and to a server-recomputed digest of
    // the concrete masked-update packet. The packet itself remains outside
    // this admission circuit; OPA correctness and norm validation are future
    // relations.
    component contextAndUpdate = Poseidon(2);
    contextAndUpdate.inputs[0] <== context_digest;
    contextAndUpdate.inputs[1] <== update_digest;

    component nymAndStatement = Poseidon(2);
    nymAndStatement.inputs[0] <== nym_current;
    nymAndStatement.inputs[1] <== contextAndUpdate.out;

    component uploadBinding = Poseidon(2);
    uploadBinding.inputs[0] <== DOMAIN_UPLOAD_BIND;
    uploadBinding.inputs[1] <== nymAndStatement.out;
    upload_binding === uploadBinding.out;

    // The central adaptive optimization: exactly U historical PRFs, where U
    // is the actual number of nonempty source-round buckets in the snapshot.
    component historicalNyms[activeBucketCount];
    for (var k = 0; k < activeBucketCount; k++) {
        historicalNyms[k] = Poseidon(2);
        historicalNyms[k].inputs[0] <== prfKey.out;
        historicalNyms[k].inputs[1] <== xi_history[k];
    }

    signal differences[blacklistSize];
    signal product[blacklistSize + 1];
    product[0] <== 1;

    // With exactly one nonempty source round, every record must refer to it.
    // This avoids selector gadgets entirely for U=1.
    if (activeBucketCount == 1) {
        for (var j = 0; j < blacklistSize; j++) {
            blacklist_bucket_indices[j] === 0;
            differences[j] <== historicalNyms[0].out - blacklist_nyms[j];
            product[j + 1] <== product[j] * differences[j];
        }
    } else {
        // For U>1, an exact one-hot selector rejects out-of-range bucket
        // values and selects the PRF output corresponding to each record.
        component bucketMatch[blacklistSize][activeBucketCount];
        signal selectorSum[blacklistSize][activeBucketCount + 1];
        signal selectedNymSum[blacklistSize][activeBucketCount + 1];

        for (var j = 0; j < blacklistSize; j++) {
            selectorSum[j][0] <== 0;
            selectedNymSum[j][0] <== 0;
            for (var k = 0; k < activeBucketCount; k++) {
                bucketMatch[j][k] = IsEqual();
                bucketMatch[j][k].in[0] <== blacklist_bucket_indices[j];
                bucketMatch[j][k].in[1] <== k;
                selectorSum[j][k + 1] <== selectorSum[j][k] + bucketMatch[j][k].out;
                selectedNymSum[j][k + 1] <== selectedNymSum[j][k] + bucketMatch[j][k].out * historicalNyms[k].out;
            }
            selectorSum[j][activeBucketCount] === 1;
            differences[j] <== selectedNymSum[j][activeBucketCount] - blacklist_nyms[j];
            product[j + 1] <== product[j] * differences[j];
        }
    }

    // In a prime field, this equation holds iff every difference is nonzero.
    product[blacklistSize] * nonzero_product_inverse === 1;
}

component main {
    public [
        registration_root,
        xi_current,
        nym_current,
        xi_history,
        blacklist_nyms,
        blacklist_bucket_indices,
        context_digest,
        update_digest,
        upload_binding
    ]
} = PiAdmitAdaptiveRoundBucketPrf(__REGISTRATION_DEPTH__, __BLACKLIST_SIZE__, __ACTIVE_BUCKETS__);
