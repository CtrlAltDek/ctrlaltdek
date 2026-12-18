# ADR 0009 — Headless vault and provider-neutral credential custody

Status: **Proposed; experimental local-vault implementation exists but is not
accepted for production**, 18 December 2026. Offline implementation and
synthetic credential experiments do not make a live deployment supported.
Acceptance requires the gates below and independent security review.

## Context

The current `vault.Vault` contract is provider-neutral in name, but disk storage
requires the native OS credential API. Linux therefore needs Secret Service and
a D-Bus session. The test container starts a temporary GNOME Keyring with a
random password; that proves API compatibility only, not durable custody.

Keep the broker as the sole authority over secrets. Treat three credential
classes separately:

1. **Application data keys** encrypt runtime records. The existing store uses a
   random profile root key to wrap partition data keys, then AES-256-GCM with
   profile/partition/record-bound associated data.
2. **Upstream connector credentials** authenticate to Git, model, forge or
   social providers. They are resolved only inside a trusted broker adapter,
   after current policy and consent checks. They are never exposed to agents,
   hooks, views, browser storage or logs.
3. **Inbound client credentials** identify an enrolled MCP client. The client
   owns its private credential; the broker holds only the minimum verifier or
   binding it needs. It is not a connector secret.
4. **External-vault authentication** belongs to the workload/runtime identity
   provider. It is not a CtrlAltDek data key or an upstream connector token.
   Prefer short-lived workload identity; do not make static bootstrap secrets
   a prerequisite.

The OS vault remains the preferred desktop custody boundary. Headless use needs
a first-class encrypted local backend with an operator-controlled unlock and
recovery lifecycle. Enterprise secret managers should be modular adapters, not
mandatory hosted infrastructure and not alternate policy engines.

## Proposed design

Retain the typed broker-facing vault abstraction and add explicit backend
capabilities: `Status`, scoped `Get`, `Set`, `Delete`, `Lock`, `Unlock`,
`Initialize`, and rotation/backup operations where supported. A backend must
identify its profile binding, persistence, lock state, recovery semantics and
availability. The broker supplies an immutable profile identity and a closed
purpose namespace; agent or request data cannot select an arbitrary vault
account or provider path.

### Local headless envelope

- Generate a random 256-bit vault master key (VMK) during initialization.
- Derive a key-encryption key (KEK) from the operator passphrase with Argon2id.
  Store only a versioned KDF descriptor, random salt, nonce and authenticated
  ciphertext for the VMK. Bound accepted parameters before KDF allocation to
  prevent hostile metadata from causing excessive CPU or memory use.
- Use a distinct random data-encryption key (DEK) for each secret entry. Encrypt
  each DEK under the VMK, then encrypt the secret under that DEK using the
  repository's vetted AES-256-GCM primitive. Alternatively, a reviewed
  implementation may use the VMK as an entry-encryption key if it preserves
  strict nonce discipline and rotation semantics. Never reuse the password-
  derived KEK as an entry-encryption key.
- Bind ciphertext with canonical, length-delimited associated data containing
  format version, installation ID, profile ID, entry ID, credential purpose,
  provider/tenant identity and key generation. Reject profile, purpose or
  identity substitution.
- Keep plaintext values and unlocked key material in broker memory only.
  Minimise copies and lifetime; clear owned buffers on delete, lock and close.
  Go does not guarantee complete zeroisation: copies, compiler/runtime state,
  GC, swap, core dumps and privileged inspection remain residual risks. Disable
  core dumps where supported; do not claim memory erasure.
- Persist a complete new encrypted snapshot by writing a private temporary file
  in the same directory, syncing it, atomically renaming it, then syncing the
  directory. Hold an exclusive process lock. Preserve the old valid file until
  the commit point; reject symlinks, hard links and unsafe ownership/modes.
- Lock means erase in-memory keys and secret values and deny credential-
  dependent calls. Restart defaults to locked. Static UI, `doctor`, and
  credential-independent read paths may be available only where they do not
  need encrypted profile state; otherwise fail clearly and do not silently
  substitute an empty store.

### Password and recovery lifecycle

The initial headless mode is **operator-assisted**: initialize and unlock via a
trusted local terminal or an equally protected local control channel. Read
passphrases from a no-echo terminal; never accept them in argv, environment,
files, logs or agent/browser context. After process/host restart, require a
fresh operator unlock. A lost passphrase is unrecoverable unless the operator
has a separately created, encrypted recovery backup. No password reset or
support override can recover ciphertext.

Backups are explicit, consistent snapshots of the encrypted runtime store and
vault envelope, with checksums/version metadata but no plaintext. Restore
requires the matching profile identity and passphrase. Keep backup keys and
copies under a separately documented custody boundary; a backup on the same
volume is not disaster recovery. Test rollback and restore before production
claims.

Credential rotation replaces one entry while preserving its purpose and
identity binding. Passphrase change rewraps the VMK under a new KEK. VMK
rotation decrypts and re-encrypts all entries and recovery material into a new
generation, then commits atomically. Interrupted rotation must leave either the
old or new complete generation recoverable, never a partial mixture. Provider
credential revocation and replacement remain separate from storage-key
rotation.

### Unattended unlock is a distinct profile

Unattended startup is disabled by default. It may be added only with a
separately approved trusted key provider such as TPM-sealed material or
enterprise workload identity. A TPM is optional and not required for Gaia.
The local vault must not store its own unlock secret in the same volume,
container image, environment, Docker secret that is itself unprotected, or
operator home file. Such relocation does not solve custody.

Operator-assisted unlock protects against offline theft of the data volume
while requiring an operator at startup; it does not protect secrets from a
compromised unlocked broker, operator session or host. Unattended unlock can
improve recovery and availability but grants a host or workload identity the
ability to unlock after restart, expanding the threat to boot chain, identity
provider, metadata endpoints, workload policy and control plane. It is not
equivalent protection.

### Provider-neutral integrations

Keep provider APIs behind narrow interfaces for wrapping/unwrapping keys or
retrieving opaque secret references. Connector adapters consume a broker-
resolved secret only for one already-authorised operation. External providers
must not bypass consent, classification, target validation, audit, egress
policy or dispatch rechecks.

Candidate enterprise adapters, evaluated independently:

- AWS Secrets Manager with IAM Roles Anywhere, ECS task role or EC2 instance
  profile as applicable.
- Azure Key Vault with managed identity/workload federation.
- Google Secret Manager with Workload Identity Federation or attached service
  identity.
- HashiCorp Vault with Kubernetes/JWT/AppRole only where the chosen workload
  flow is reviewed; avoid long-lived token bootstrap.

The external provider stores or unwraps only the key/secret material assigned
to it. Use least privilege, exact resource versions, bounded cache TTL, audited
access, explicit egress, rotation/revocation propagation and fail-closed
behaviour when unavailable. No provider SDK is required for the local backend.

## Candidate comparison

| Candidate | Strengths | Limitations | Decision |
|---|---|---|---|
| Native OS keychain (`go-keyring`) | Uses established desktop custody; OS unlock and ACL model | Linux headless needs a Secret Service session; APIs differ by OS; native sign-off remains outstanding | Keep as desktop backend; do not require on headless Linux |
| Go `crypto/aes` + `cipher` and random source | Already used for authenticated record encryption; standard library; AES-GCM | No password KDF; nonce/key lifecycle remains application responsibility | Reuse for the local envelope with unique per-entry keys/nonces and bound AAD |
| `golang.org/x/crypto/argon2` Argon2id | Password-hardening memory and CPU cost; established Go implementation of RFC 9106 | KDF parameters need local ARM64 benchmark; memory/CPU DoS if metadata is not bounded; Go package is not FIPS validated | Preferred passphrase KDF, versioned and benchmarked; no weak fallback |
| `filippo.io/age` passphrase files | Small, reviewed file-encryption format and passphrase workflow | File-oriented API; does not by itself provide profile/purpose binding, multi-entry lifecycle, atomic rotation or broker lock semantics | Not selected as the vault model; may inform backup format review |
| `github.com/99designs/keyring` or generic filesystem keyring | Broad backend abstraction | Backend-specific protection varies; file/password defaults can silently weaken custody | Do not use as a universal abstraction or implicit fallback |
| TPM-backed sealing (`go-tpm`) | Hardware-bound unlock can support unattended startup | Hardware and provisioning are not universal; boot-state, recovery and policy complexity | Optional future provider; never required for Gaia or desktop |
| Cloud secret-manager SDKs | Mature hosted control planes, audit, workload identity and rotation | Network, IAM, egress, dependency and account lifecycle; outages block access | Separate enterprise adapters after local lifecycle and policy review |

## Prototype evidence and limits

The current branch implements an explicit Linux/desktop-independent local
storage-key backend and an operator-assisted container wrapper. These are
experimental; this ADR remains proposed. The local envelope uses Argon2id with
64 MiB, 3 iterations and one lane, wrapping a random VMK; random per-entry
DEKs encrypt values, and profile/purpose/identity context is authenticated.
Synthetic tests cover wrong passphrases, tampering, cross-profile/purpose
substitution, restart persistence, rotation, vault-only backup/restore,
concurrent access and pre-/post-commit failures. A three-iteration sample on
Pi 4-class ARM64 measured about 732 ms per derivation, 761 ms per vault unlock,
755 ms per app startup/close and 109 us per scoped retrieval. Unlock allocated
about 67.1 MB. Linux reported 200,568 KiB peak RSS for the benchmark process,
including the Go test harness/runtime, not an isolated product process.
Broader workload latency and peak production RSS are not established.

The broker unlocks the local vault from a no-echo terminal at startup and locks
it on normal close. The application and trusted UI do not currently run in a
locked state; `doctor` can report locked/missing/error status. This vault
currently provides application storage-key custody only. Provider connectors,
external vault adapters, unattended unlock, TPM support and secret-bearing
agent operations are not implemented. Agents have no vault lifecycle API.

The container wrapper creates a distinct named volume, uses the non-root image,
read-only root filesystem, dropped capabilities, no host socket mounts, an
explicit existing Docker network and loopback-only host publishing. It is
foreground-only and has no restart policy. Docker isolation and egress behavior
have not yet been verified by container CI. The current backup command exports
only the encrypted vault file, not a consistent snapshot of SQLite databases,
audit/policy state and profile metadata; full disaster recovery is therefore
not supported. OS-specific atomic replacement, Windows behavior and
crash/race tests remain release gates.

## Persistence, container and network boundaries

The supported container must remain non-root, unprivileged, without Docker
socket or host keychain/D-Bus mounts, with dropped capabilities, read-only
image filesystem and only an explicit private persistent-data mount. It binds
loopback by default; exposure requires a separate TLS, origin, pairing, network
policy and operator decision. A dedicated Unix control socket may be used for
operator unlock only if its directory is private, it is not mounted into
untrusted containers, and no browser or agent route can invoke vault lifecycle
operations.

Fixture and live use distinct profile directories, encrypted vault state,
storage keys, pairing/session state, queues and audit records. Fixture mode
remains permanent, in-memory, labelled, and incapable of external effects. Do
not persist fixture credentials into a real vault.

Respect the managed route manifest and enterprise proxy/trust-root policy.
Vault-provider egress is an explicit capability with fixed provider endpoints
and activity-specific policy; never add a generic URL tunnel or fallback route.

## Phased implementation and release gates

1. **Architecture/contracts (prototype documented):** typed provider-neutral
   interfaces, lifecycle status, key/credential class separation,
   threat-model updates and test boundaries. No new credentialed live
   capability.
2. **Offline local vault (experimental implementation):** encrypted file
   envelope, profile/purpose AAD,
   private atomic persistence, operator-assisted init/unlock/lock, passphrase
   rewrap, VMK rotation, backup/restore and synthetic-credential adversarial
   tests. Run KDF and memory benchmarks on the Gaia-class ARM64 host. Keep
   external providers and unattended unlock disabled. Full-store backup and
   recovery and independent review remain open.
3. **Broker/runtime integration (partial prototype):** explicit backend
   selection, `doctor` and trusted UI status, startup terminal unlock and
   profile isolation are implemented. Locked-mode UI, comprehensive secret
   leakage tests, and proving broker-only credential resolution remain open.
   Preserve current OS and fixture defaults.
4. **Container packaging (experimental wrapper):** a persistent, loopback-only
   foreground command with operator-assisted unlock, isolated data volume,
   non-root process, no host sockets and no implicit restart-unlock is
   documented. Verify Docker isolation, egress and fresh CI on each supported
   architecture before production approval.
5. **Enterprise and optional unattended providers:** one modular integration
   at a time, workload identity first, reviewed egress/IAM/rotation/recovery,
   with threat-specific acceptance. TPM is optional. No provider is a
   prerequisite for the free local backend.

Production gates include independent cryptographic/security review; KDF timing
and peak memory on Gaia-class hardware; fuzz/tamper, crash/atomic-write,
rotation/recovery, profile-swap, secret-leak, race and container-isolation
tests; local key lifetime and dump/swap review; explicit backup/restore drill;
fresh CI; and documented restart/lock/recovery behaviour. A passing unit test
or a working fixture is not sufficient.

## Operator decisions and open questions

Proposed conservative defaults pending operator approval:

1. Headless mode requires a local no-echo terminal unlock after every restart.
   Should the trusted control UI remain unavailable until unlock, or may it
   provide a locked status shell with no profile data?
2. Recovery is an explicit operator-created encrypted export with a separate
   custody location; loss of both passphrase and recovery copy is permanent.
   Select recovery-file format and retention before enabling production use.
3. KDF parameter floor and target latency must be selected from Gaia benchmarks
   and an independent review; never accept file-specified parameters below
   reviewed minimums.
4. Decide whether local vault backup may be restored to another host/profile.
   Default is no cross-profile import; a reviewed migration must rebind identity.
5. Each enterprise integration requires its deployment owner to approve
   workload identity, scopes, egress route, audit retention and outage policy.
6. Unattended unlock, TPM, external provider implementations and network-
   exposed control are separately gated and are not in the initial local-vault
   acceptance.

## Consequences

The desktop experience retains native keychains. Headless deployments gain a
free self-hosted path without D-Bus or a commercial service, at the cost of
operator presence on restart and explicit recovery duties. When locked,
credential-dependent actions fail closed. No static secrets are introduced to
make Docker restart unattended.
