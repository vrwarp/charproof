# Charproof core architecture and verification

**Target audience:** Software engineers, cryptographers, and systems architects

**Domain:** Applied cryptography and distributed systems (`src/core/`)

## 1. Introduction: the problem space

Standard web applications offload trust and state management to a central server. If a user logs in from a new device, the server issues a session token. If a device is revoked, the server deletes the token.

Charproof operates under a zero-knowledge (end-to-end encrypted) threat model. The server is treated as an untrusted, adversarial datastore. It cannot read user payload data, and it does not hold any encryption keys.

### The core challenge

If the server cannot see the keys, how does a user access their data from multiple devices? How do they add a new device? And how do they revoke a compromised device without losing access to their own data?

The solution requires a distributed key-management protocol where cryptographic trust is passed directly from device to device. Orchestrating this protocol over a NoSQL document store (Firestore) introduces risks of concurrency anomalies, replay vulnerabilities, and race conditions.

If Device A revokes Device B at the same millisecond Device B approves Device C, the system could enter an illegal state where compromised keys remain active. Preventing this requires clear protocol design, atomic transition invariants, and model-based verification.

## 2. Core cryptographic concepts

Before reading the TypeScript implementation, review the vocabulary of the cryptosystem:

* **Account Master Key (AMK):** A symmetric AES-GCM 256-bit key. This is the root of trust used to encrypt user credentials and keystore entries. The server never sees this key in plaintext.
* **Device identity keys:** Every physical device generates an asymmetric RSA-OAEP key pair.
  * **Public key:** Uploaded to the server. Other authorized devices use this to encrypt data intended for this device.
  * **Private key:** Stored locally on the device (e.g., IndexedDB). It never leaves the device.
* **Key wrapping:** We do not send the AMK over the wire in plaintext. Instead, we wrap (encrypt) the AMK using the target device's public key. The target device uses its private key to unwrap the AMK.
* **The keyring:** A dictionary stored on the server mapping an AMK version to a list of authorized devices:
  ```json
  "keyring": {
    "amk_v1": {
      "device_A": "wrapped_amk_bytes_base64",
      "device_B": "wrapped_amk_bytes_base64"
    }
  }
  ```

## 3. Technical design: the state machine

`src/core/deviceLogic.ts` implements a distributed state machine for key management. The shared state is represented by the `AccountKeysDocument`.

### State transitions

#### 1. Genesis (`prepareGenesisDocument`)
When a user registers for the first time, the client:
1. Generates the first AMK (`amk_v1`).
2. Generates device identity keys.
3. Wraps the AMK using its own public key.
4. Uploads the initial `AccountKeysDocument` to the server.

#### 2. Requesting access (`preparePendingDeviceRequest`)
A new device wants to join. It cannot read the AMK yet.
1. Generates an ephemeral AES key.
2. Creates a `PendingDevice` document.
3. Wraps the ephemeral key for every currently authorized sponsor device in the system.

#### 3. Approving access (`preparePendingDeviceApproval`)
An authorized device (the sponsor) sees the pending request.
1. Unwraps the ephemeral key using its private key.
2. Validates the request.
3. Wraps the active Account Master Key (AMK) using the new device's public key.
4. Appends the new device to the authorized `devices` list and updates the `keyring`.

#### 4. Revocation and key rotation (`rotateKeys`)
When a device is lost or compromised, it must be expelled. Deleting it from the database is not enough because it already knows the previous AMK.
1. The revoking device generates a new AMK (`amk_v2`).
2. It encrypts all metadata with the new AMK.
3. It creates a new keyring entry for `amk_v2`.
4. It wraps `amk_v2` for every authorized device except the revoked device, and purges the revoked device from historical keyring versions.
5. It updates `activeAmkId` to point to `amk_v2`.

### The event-sourced ledger model (`sessionLogic.ts`)

Alongside device lifecycle management, Charproof implements an end-to-end encrypted, event-sourced transaction ledger. Application actions are preserved as a sequence of encrypted event envelopes on the untrusted server.

#### 1. Appending to the ledger (`prepareAppendEventEnvelope`)
When a device performs an action:
1. It signs the action object using its identity signing private key (ECDSA).
2. It constructs an envelope:
   ```json
   {
     "publicKey": "signer_identity_public_key_base64",
     "signature": "ecdsa_signature_bytes_base64",
     "action": { "type": "CREATE_POLL", "title": "...", "timestamp": 123456789 }
   }
   ```
3. It encrypts the serialized envelope using the ledger's symmetric AES-GCM key.
4. The encrypted data and initialization vector (IV) are appended to the ledger.

#### 2. Processing and decrypting ledger events (`processLedgerEventSnapshot`)
To build the current application state, a device fetches the ledger history:
1. For each event envelope, it decrypts the payload using the ledger symmetric key.
2. It extracts `publicKey`, `signature`, and `action` from the decrypted JSON.
3. It verifies the signature of the action using `verifySignature` (and checks the authorized-signer allowlist when configured). If verification fails, the event is discarded to protect the client against forged or tampered events.

## 4. Verification strategy: model-based testing

Unit tests alone miss concurrency and ordering bugs in distributed key management. The core test suite combines XState model-based path testing with `fast-check` property-based fuzzing.

### Phase 1: model state path traversal (XState)

Located in `__tests__/xstatemodel.test.ts`, the suite uses `@xstate/test` to verify state transitions. Instead of writing only linear assertions, we define state machines representing our entities:

1. **Device lifecycle machine:** `Unregistered` → `Pending` → `Authorized` → `Revoked`
2. **Keyring ecosystem machine:** `Uninitialized` → `Active` (AMK v1) → `Rotated` (AMK v2)
3. **Ledger event machine:** `Empty` → `Appending` → `Snapshot`

#### Detailed ledger event machine verification
The ledger event machine checks our event-sourcing and cryptographic verification rules:
* **`Empty` state:** Asserts that the ledger is empty.
* **`Appending` state:** Triggers event creation using `prepareAppendEventEnvelope` and checks that event decryption and ECDSA signature validation succeed.
* **`Snapshot` state:** Simulates a client downloading a batch of history, executing `processLedgerEventSnapshot` to decrypt and verify the history under the active key.

### Phase 2: combinatorial adversarial fuzzing (`fast-check`)

Located in `__tests__/fastcheck.test.ts`, `fast-check` generates random interleaved sequences of operations to try to break our preconditions.

#### 1. Standard ledger and lifecycle commands
* **`AppendEventCommand`:** Generates signed and encrypted ledger actions using a device's identity private key and active key.
* **`ReadSnapshotCommand`:** Decrypts and verifies the signature of all events in the ledger to ensure consistent state reduction.
* **`TimeTravelCommand` (time skew):** Advances the simulated clock by arbitrary intervals, verifying that expired pending join requests are rejected.

#### 2. Adversarial Byzantine and chaos commands
We define `fc.Command` classes representing both standard actions and hostile server or client behaviors:
* **`ZombieApproveCommand` (zombie sponsoring):** Simulates a revoked device attempting to sponsor a newly joining device using its stale AMK. The test asserts that cryptographic wraps or transaction boundaries reject it.
* **`ReplayPayloadCommand` (stale ciphertext replay):** Collects historical Firestore states and attempts to replay them to overwrite subsequent keyring records. The test verifies that active AMK version mismatch checks prevent the write.
* **`MutateCiphertextCommand` (ciphertext tampering):** Injects bit flips and corrupts wrapped keys. The test verifies that tampering is caught during unwrap and throws integrity errors.

#### 3. Security invariants
After every command in a fuzzing sequence (up to 35 random actions), a set of security invariants runs to confirm:
* **AMK isolation invariant:** Only currently authorized devices hold keyring wraps for the active AMK.
* **Ephemeral wrap completeness:** Every active sponsor is wrapped in pending requests.
* **Forward secrecy invariant (ledger protection):** Once a device is revoked and the key is rotated from `AMK_v1` to `AMK_v2`, `AMK_v1` cannot decrypt subsequent ledger events created in the new epoch.
* **PRF exclusivity invariant:** PRF recovery methods continue to unwrap the active Account Master Key across consecutive rotations.

## 5. Development guidelines: modifying the core

When modifying the zero-knowledge core, keep these validation suites intact and up to date.

### How to modify and add state logic safely

1. **Implement core logic first:** Update functions in `deviceLogic.ts` or `sessionLogic.ts` using pure functional TypeScript without hidden side effects.
2. **Reflect changes in the XState model (`xstatemodel.test.ts`):**
   * If you introduce a new state (e.g., `Muted`), add it to the `createMachine` definition.
   * Define the transitions to and from the new state.
   * Write cryptographic assertions in the `meta.test` block of the new state.
   * Add the trigger event and target execution function inside `.withEvents()`.
3. **Add adversarial commands in the fuzzer (`fastcheck.test.ts`):**
   * If you add a new capability (e.g., recovery key rotation), define a corresponding `fc.Command` class.
   * Implement `check` to define when the command is allowed to run.
   * Implement `run` to execute the database transaction and local crypto routines and assert the expected outcomes.
   * Append the command generator to the `fc.commands()` array within `fc.assert`.
4. **Preserve the invariants:** Ensure your changes satisfy the invariants checked by `verifySecurityInvariants`.

## 6. Running the verification suites

All tests run with Vitest. To run the full suite (unit tests, integration tests, XState path plans, and `fast-check` fuzzer runs):

```bash
npm test
```

### Tips for debugging fuzzing failures
If `fast-check` discovers an edge case that violates an invariant:
1. Check the failure output for the `seed` and `counterexample` path.
2. The `counterexample` shows the minimal sequence of actions (e.g., `RequestJoin`, `Approve`, `Revoke`, `ZombieApprove`) that triggered the failure.
3. Pass the seed to `fc.assert(fc.asyncProperty(...), { seed: <seed> })` to reproduce the execution path deterministically while debugging.
