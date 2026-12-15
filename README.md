# Aegis research artifact

This artifact includes the Aegis admission and timed-blacklist implementation, a three-round functional demo, and data corresponding to selected figures and the client-cost table in the manuscript.

## Run the demo

Use Python 3.12 and Node.js with npm. From this directory:

~~~sh
python -m pip install -r requirements.txt
npm ci
python run_demo.py
~~~

The demo runs locally with five synthetic clients, three committee members, a reconstruction threshold of two, and four-coordinate integer updates. The ban lasts one round. The bundled Groth16 proving keys, verification keys, and witness generators are for the two demo circuit configurations. The demo uses snarkjs to generate and verify proofs. It creates temporary registration, key, and witness files locally and removes them on exit. An internet connection is needed to install dependencies. The demo itself has no network services or dataset downloads.

Expected output:

~~~text
Round 1: proofs=5, attributable_violations=3, blocked=0, aggregated=2, plaintext_check=PASS
Round 2: proofs=2, attributable_violations=0, blocked=3, aggregated=2, plaintext_check=PASS
Round 3: proofs=5, attributable_violations=0, blocked=0, aggregated=5, plaintext_check=PASS
Aegis functional demo: PASS
~~~

In round 1, the three test submissions with mismatched auxiliary round fields pass anonymous eligibility verification and are excluded at the committee check. In round 2, those clients generate new pseudonyms but cannot construct a valid blacklist non-membership witness. In round 3, their entries expire and all five clients contribute. Each round checks that the recovered aggregate equals the sum of the accepted synthetic updates. This is a single-process functional profile with a trusted committee and small participant sets. The manuscript's minimum aggregation size, malicious-committee extension, and timed performance experiments are outside this demo.

Validated locally on Windows 11 with Python 3.12.3, Node.js 26.13.1, and snarkjs 0.7.6.

## Contents

| Path | Contents |
|---|---|
| run_demo.py | Local lifecycle harness using the original admission and aggregation modules. |
| protocol/ | The upload-bound admission circuit template, client/server admission helpers, timed blacklist, and OPA-style reference aggregation. |
| demo-setup/ | Two prebuilt Groth16 demo configurations with zero active entries and three entries from one historical round. These are research fixture parameters. |
| data/ | Measured accuracy curves, functional round results, scalability and client-cost figure values, and blacklist timing summaries and batch records. See the [data notes](data/README.md). |

The demo and the manuscript measurements use different configurations. The data directory provides the comparison values and available measurements. Re-running model training, the full scalability benchmarks, and the Appendix A committee evaluations requires the original experiment runners.
