# Identity Kernel — Roadmap

Execution tracker for this repository only. Architecture lives in
`scnehaux-architecture`; nothing here overrides a SAD, an ADR, or a standard.

Week numbers are relative to the first build week, not calendar dates.

## Position in the build order

This repository runs the **proof-of-concept track**, in parallel with the control-plane
build rather than ahead of it. Every question below is answered against a
digest-pinned Keycloak release, and no answer invalidates an authority schema, a state
machine, an outbox engine, or a boundary control in the other repositories.

Four of the seven enterprise proof-of-concept questions are answered here. The other
three concern adapters in `identity-control`.

## Design status

| TDD | Subject | Status |
| :-- | :-- | :-- |
| `TDD-identity-kernel-001` | Realm topology, issuer identity, claim projection | approved |
| `TDD-identity-kernel-002` | Signing key custody, identity, rotation | approved |
| `TDD-identity-kernel-003` | Event listener extension and completeness reconciliation | approved |
| `TDD-identity-kernel-004` | Hosted login theme, accessibility, and disclosure discipline | approved |
| `TDD-identity-kernel-005` | Image build, digest pinning, and upgrade compatibility | approved |

## Proof-of-concept, in order

Run in this order. The first is the only one whose answer can force an extension or a
standard amendment, so it reports by day three.

| # | Question | Failure consequence |
| :-- | :-- | :-- |
| 1 | **Protocol mapper coverage** — which of access token, ID token, UserInfo, introspection can carry `principal_id` | Access token uncovered is the escalation case. Partial coverage of the other three is pre-decided in `TDD-identity-kernel-001` and needs no amendment |
| 2 | **Attribute search semantics** — is `q=scnehaux_principal_id:{id}` exact-match, and how does it paginate | Changes the recovery mechanism in `identity-control`; the creation path is unaffected |
| 3 | **Attribute immutability** — does the declarative user profile prevent administrator edits as well as self-service edits | Determines whether immutability is enforced or only detected |
| 4 | **Issuer URI form** — can `/realms/{name}` be removed while remaining supported | **Irreversible once tokens are issued.** Both outcomes are already decided; the answer is recorded either way before the first token |

Questions 5 through 7 — projected context representation, session removal granularity,
and context switch mechanism — are exercised here but decided in `identity-control` and
`organization-control`, because their consequences land there.

## Week 1 · Pinned instance and the realm contract

- ✅ Digest-pinned Keycloak running from the image build — **the upstream image is pinned by digest**
  (`image/keycloak.ref`, 26.7.5 since 2026-10-01; 26.7.4 before). The kernel image is built from that
  digest plus the login theme (TDD-005 1.4.0), and every CI job and the development server run it. The
  `image-build` workflow builds it twice from nothing and compares the two (TDD-005 1.6.0 §Build
  Reproducibility, first run 37686287003):
  - ✅ the image holds no secret, no realm export and no development keystore: its own layers hold
    only Keycloak's build output and the theme as git holds it;
  - ✅ a CycloneDX 1.7 bill of materials lists every extension with its version (none yet), the theme
    by its git tree id, and Keycloak's own packages. The run keeps it until the image is published;
  - ⏳ **the same digest, the one part of this item not met.** Keycloak's `kc.sh build` writes about
    130 classes with random names (ByteBuddy's accessor suffix) and dated jar entries. Every other
    layer and file is the same, and a difference anywhere else fails. Recorded on every run; it closes
    when Keycloak's build is deterministic. It is not part of Week 1's exit, which is met (below)
- ✅ Every shipped image scanned for vulnerabilities (STD-GLB-009 1.4.0 §Container Images) — the
  `image-scan` workflow builds the kernel image and realm-apply's, and scans them and every
  digest-pinned image `deploy/dev/compose.yaml` names, on every change and daily, with Grype pinned
  by digest (`scripts/image-scan.sh`). It fails on a High or Critical vulnerability with a fix. The
  pinned Keycloak 26.7.5 had none; the first scan moved the Caddy and alpine/git pins. A finding in
  Keycloak is fixed by moving `image/keycloak.ref`, through the compatibility suite
- ✅ Images remediated to STD-GLB-009 1.8.0 §Container Images (lands with scnehaux-architecture #86;
  TDD-005 1.8.0 §Images the Stack Runs). The daily scan of 2026-10-10 (run 38047364279) failed on
  GO-2026-6603 to GO-2026-6613 in two third-party Go binaries, `/usr/bin/caddy` and alpine/git's
  `/usr/bin/git-lfs`:
  - ✅ **the proxy is built from source**, the one publicly exposed image: Caddy 2.11.7 with
    `golang.org/x/net` v0.60.0 on Go 1.27.2 (`deploy/dev/caddy.Dockerfile`), overlaid on the pinned
    `caddy:2.11.7-alpine`; GO-2026-6612's BOD 26-04 time ran to 2026-10-13. Compose builds it;
  - ✅ **realm-apply runs on `alpine:3.24` with git only**: no git-lfs, no perl; git 2.54.0, pcre2
    10.49-r0, zlib 1.3.2-r1. The pcre2 exception is gone;
  - ✅ `zlib>=1.3.2-r1` upgrade lines (CVE-2026-85091) in both images this repository builds;
  - ✅ `.grype.yaml` holds one rule in rule 5's form: `zlib` 1.3.2-r0 in Postgres, `affected`, review
    by 2026-11-16, after PostgreSQL's 2026-11-12 minor release (Table 1 limit 2027-01-05). `scripts/image-scan-rules.py` checks every rule's form
    and dates before each scan
- ✅ **The kernel's `pcre2` is upgraded where it is built** (TDD-005 1.9.0 §Images the Stack Runs). The
  daily scan of 2026-10-17 (run 39020523059) failed on `pcre2` 10.40-6.el9 in Keycloak 26.7.5's base,
  fixed in 10.40-7.el9_8 (RHSA-2026:81532: CVE-2026-103111, CVE-2026-86145, CVE-2026-89161).
  `image/Dockerfile` upgrades it in a digest-pinned ubi9 stage, by Keycloak's documented RPM pattern
- ✅ **The `pcre2` stage ends with the Keycloak pin.** No 26.7 release carries the fix; 26.8.1 does.
  When `image/keycloak.ref` moves to an image with 10.40-7.el9_8 or later, the ubi9 stage, its `COPY`
  and the allowance in `scripts/image-build-compare.py` go. Done 2026-12-15 with Keycloak 26.8.2, which carries
  pcre2 and ca-certificates fixed: the stage now upgrades `glibc` alone, and the allowance names glibc's files (TDD-005 1.17.0)
- ✅ **Two Critical findings with a fix, rebuilt the day they were found** (added 2026-10-24;
  TDD-005 1.14.0 §Images the Stack Runs; STD-GLB-009 §Container Images rules 4, 8 and 10). The scan
  of 2026-10-24 (run 40140571183 on main) failed with nothing here changed:
  - the proxy's `brotli-libs` 1.2.0-r0, CVE-2026-111497, fixed in 1.2.1-r0. The proxy is publicly
    exposed; not in the KEV, Automatable no, Technical Impact total: BOD 26-04 gives 14 days, by
    2026-11-07. `caddy.Dockerfile` upgrades it beside `zlib`;
  - the kernel's `ca-certificates` 2025.2.80, CVE-2026-114406, fixed in 2026.2.92_v9.0.319-90.3.el9_8.
    Not exposed, not in the KEV, no Vulnrichment record yet: at most 60 days, by 2026-12-23. The `pcre2`
    stage upgrades it and extracts the trust store the micro root cannot, and the reproducibility check
    allows the package's public anchors;
  - not fixable by rebuild yet, so not in the gate: `java-21-openjdk-headless` (CVE-2026-91403,
    CVE-2026-91415) and `libcrypto3`/`libssl3` 3.5.8-r0 (four High), which have no fixed version
- ✅ **The proxy's `curl` upgraded where it is built** (added 2026-10-31; TDD-005 1.15.0 §Images the
  Stack Runs). The daily scan failed from 2026-10-26 on `curl`/`libcurl` 8.22.0-r0 in the proxy, seven
  Critical and 17 High, fixed in 8.23.0-r0. Two are Automatable with total impact on a publicly exposed
  image: BOD 26-04 gave 3 days, to 2026-10-29, which passed before the failure was read.
  `caddy.Dockerfile` adds `curl` and `libcurl` to its upgrade line. From 2026-10-28 the proxy's
  binary also failed on `go-jose/v4` v4.1.5 (GHSA-mgcc-cww5-fp2q; Automatable, partial: 14 days, by
  2026-11-11); the source build replaces it with v4.1.6, as it replaces `x/net`
- ✅ **The findings of 2026-11-05 fixed where they are built** (added 2026-11-10; TDD-005 1.16.0 §Images the
  Stack Runs; ISMS-008 NC-4). The daily scan failed from 2026-11-05 unread. The proxy's source build replaces
  x/net (v0.62.0, GO-2026-6860) and compress (v1.20.2, GO-2026-6865) and requires musl 1.2.5-r24; realm-apply
  requires musl 1.2.6-r3; the PostgreSQL pin moved to the 17.11-alpine3.24 rebuild of 2026-11-06, closing
  CVE-2026-85091. The proxy is publicly exposed and the fix came five days after detection. Open: zlib
  CVE-2026-4738 in the database image, `affected` until the PostgreSQL 17.12 image, review 2026-11-20. Added 2026-11-11: libxslt (CVE-2026-125350, in the KEV) and krb5-libs in the PostgreSQL base; the migrate stage upgrades both, and the database image waits under `affected` rules until 2026-11-14 for the PostgreSQL 17.12 image, or runs an image built from the pin with the upgrade line. Closed here on 2026-11-13: the pin moved to PostgreSQL 17.12, which carries the zlib, libxslt and krb5-libs fixes, and the database exceptions went (TDD-005 1.16.2); each closes on the development server when it runs the new pin (STD-GLB-009 rule 8, ISMS-008 NC-5).
- ⏳ **Two findings in Keycloak 26.7.5 wait for the next `image/keycloak.ref` move; one, Guava, still waits** (added 2026-10-31;
  TDD-005 1.15.0). `.grype.yaml` holds an `affected` statement for each, reviewed by 2026-11-30:
  - `guava` 33.5.0-jre, CVE-2026-102554, fixed in 33.7.2, which no Keycloak release carries yet
    (keycloak/keycloak#54110). Not exposed, not in the KEV, Automatable no, partial: by 2027-01-26;
  - `java-21-openjdk-headless` 21.0.12, CVE-2026-91415, fixed in RHEL as 21.0.13
    (RHSA-2026:88349). Not upgraded in the ubi9 stage, because a `COPY` cannot remove the old JDK
    directory or move its `alternatives` links. Not exposed, not in the KEV, Automatable no, partial:
    by 2027-01-29
  Decided again on 2026-12-15, after the review date passed unread (TDD-005 1.16.3): Guava is reviewed by 2027-01-12 (keycloak/keycloak#54110 closed as a duplicate of #54855, still open), and the JDK by 2026-12-31 for the move to Keycloak 26.8.2.
  The JDK closed with that move (TDD-005 1.17.0), and Guava moved to 33.6.0-jre, still below the fix, by 2027-01-26.
- ✅ **Keycloak 26.8.2 (TDD-005 1.17.0).** The pin moves to 26.8.2 as rebuilt on 2026-12-07, which drops the kernel's findings of 2026-12-11 in the JDK (CVE-2026-114938, Critical; four High; CVE-2026-91415) and sqlite (three High). The stage that upgraded `pcre2` and `ca-certificates` now upgrades `glibc` (CVE-2026-136270). Service accounts get the `kc-admin-api` scope (`admin-api-scope.sh`; an existing server runs it once for three accounts, `deploy/dev/README.md`), the realm lists the audience and hardcoded-claim mapper types for client administrators, and the TOTP page override is made again. Each finding closes on the development server when it runs the new image.
- ⏳ **The kernel writes `client_id` itself** (owner's decision of 2026-12-15, TDD-005 1.17.0). A mapper in the kernel image writes the requesting client's `client_id` into its access tokens, realm-apply puts it on every client through a default scope, identity-control stops writing its hardcoded-claim mapper, and the realm then lists the audience mapper alone. Until then a leaked registration key could put a fixed claim into a client's tokens; identity-control's sweep removes any such mapper (TDD-identity-control-003 1.41.0).
- ✅ **The findings of 2026-11-19 to 2026-12-11 in the proxy, realm-apply and the database.** OpenSSL (four High) and busybox in the proxy and realm-apply, GO-2026-7052 in the proxy's Caddy build (go1.27.5, x/net v0.64.0), and OpenSSL and libxml2 in the database through the upstream rebuild of 2026-12-10 (TDD-005 1.16.3). Each closes on the development server when it runs these images (STD-GLB-009 rule 8).
- ✅ **Go 1.26.12 in realm-apply and the PostgreSQL rebuild of 2026-12-16** (TDD-005 1.17.1). GO-2026-7051 in realm-apply, and krb5-libs 1.22.3-r0 (three High) in the database, found on 2026-12-16. Each closes on the development server when it runs these images.
- ⏳ **busybox in the database image.** The rebuilds of 2026-12-10 and 2026-12-16 carry busybox 1.37.0-r31 (CVE-2026-140044); `affected` until 2027-02-09, reviewed by 2027-01-08 to move the pin or build from it with the upgrade line.
- ⏳ **An alert on a failed scheduled scan.** The scan failed for five days before anyone read it
- ⏳ **Caddy's source build ends with a release.** caddyserver/caddy#8179 moved x/net to v0.60.0 on
  2026-10-09; no release carries it yet (v2.11.7 is the latest). When one does, built with Go 1.26.9 or
  later, compose pulls it by digest again and `caddy.Dockerfile` goes, through `deploy-dev`'s `stack`
  and `tunnel` jobs
- ✅ **Postgres's `zlib`**: the pin moved to the 17.11-alpine3.24 rebuild of 2026-11-06 (zlib 1.3.2-r1),
  then on 2026-11-13 to `postgres:17.12-alpine3.24` (TDD-005 1.16.2), and the rule went
- ✅ Realm definition applied and diffed by the pipeline — `cmd/realm-apply`, which the development
  server runs as a one-shot job on every `docker compose up`, so a pulled change reaches the realm without
  a remembered command, and console drift fails the next up instead of being overwritten. CI applies the realm
  with it, and a second run must find nothing to change, before the suite and again after it.
  Console drift is judged against the definition at the recorded revision and refused. Rendering
  per environment is only an environment guard so far, because nothing in `realm/` varies by
  environment yet. The first value that does is the hostname of a long-lived server
- ✅ Question 1 executed and reported — **outcome 1**, all four surfaces covered; see below
- ✅ Questions 2 and 3 executed — **search is exact**; **immutability is detected, not enforced**;
  see below
- ✅ The provider-scope profile — `scnehaux-provider` and the `scnehaux_provider_scope` attribute, as
  STD-IAM-002 §3.2.1 requires. It is what identity-control accepts to mint a Principal, and `compat/`
  asserts it with a real Authorization Code + PKCE login, because `auth_time` exists only for one

- ✅ `provider_scope` is no longer issued (TDD-identity-kernel-001 1.9.0). identity-control decides
  provider authority from its projection of Organization's grants (TDD-identity-control-006), and
  STD-IAM-002 §3.1.1 forbids reading a grant from a claim, so the mapper and the
  `scnehaux_provider_scope` attribute leave the definition. `realm-apply` deletes the mapper from a
  live realm.
  - ✅ **The attribute is retired** (TDD-identity-kernel-001 1.18.0 §Declarative User Profile). The
    apply deletes nothing, so no realm-apply step removes it from a live realm; every environment is
    built from zero (`deploy/dev/README.md`), so none holds it. `realmdef.RetiredAttributes` refuses a
    definition that declares it again, and `compat/apply_test.go`
    (`TestTheRealmHoldsNoRetiredProfileAttribute`) asserts the applied realm's user profile holds
    none

- ✅ The workload profile — `scnehaux-workload`, carrying `principal_id`, `subject_type` and
  `workload_owner` (STD-IAM-002 §3.2.1). A workload's token comes from the client credentials grant
  and is issued for its client's service-account user, so identity-control writes the workload's
  attributes there. The built-in `acr` scope, a realm default, puts `acr=1` in that token, which
  STD-IAM-002 prohibits for a workload, so identity-control detaches it from a workload client
  (compat run 36739171569 found it). `compat/workload_test.go` asserts the token with a real
  key-signed grant and the scope detached, and that `workload_owner` reaches no internal token
  (first passing run 36739629606, 26.7.4). It unblocks workload registration in
  identity-control (TDD-identity-control-003) and TDD-identity-control-004

**Exit:** the declared realm contract is asserted by test — issuer form, claim presence
per covered surface, and the four closed creation paths.

✅ **Exit met.** The `compat` workflow's `contract` job asserts all three on every change: the issuer
form (`TestQuestion4IssuerURIForm`), every covered surface (`TestQuestion1ProtocolMapperCoverage`),
and the four paths (`TestSelfRegistrationIsClosed`, `TestTheUserCannotChangeTheirOwnIdentifier`,
`TestFederatedFirstLoginCreatesNoUser`, `TestOnlyServiceAccountsManageUsers`). Latest main run
37683329327, on 26.7.5.

### Question 1, answered

Against `quay.io/keycloak/keycloak@sha256:82a77884…29b2c` (26.7.4) on 2026-09-25, compat run
36105049194: the access token, ID token, UserInfo and introspection all carry `principal_id` and
`subject_type` through the supported user-attribute mapper, with identical values. **Outcome 1:
adopt the target configuration.** No restricted extension and no standard amendment.

The answer is now the contract. `realm/contract.json` declares the four surfaces, and a release
that stops covering any of them fails `compat/` rather than quietly reporting outcome 2 — the
suite carries a negative control proving it can see a missing claim, without which that
assertion could not fail.

**One finding the question did not ask.** Introspection is audience-restricted in this release:
a client may introspect only a token whose `aud` names it, and anything else gets
`{"active":false}` with the event reason *"Client … is not in the token audience"*. It agrees
with the estate's model — tokens are audience-scoped, and the party that introspects is the API
they are for — but a consumer that introspects with a client outside `aud` will read every token
as inactive, which is a fail-closed outage rather than a leak. Recorded in TDD-identity-kernel-001.

### Questions 2 and 3, answered

Same image, same date, compat run 36106484382.

**Question 2, attribute search.** Search is exact: no prefix, substring, or extension
matches. It also finds disabled users, pages through `first`/`max` without loss, and
`/users/count` honours `q`. Recovery may branch on the count as returned. Two findings
land in `identity-control`:

- **Search is case-insensitive.** Identifiers must always be written in canonical
  lowercase.
- **Keycloak accepts two users holding one identifier.** The many-match branch and the
  reconciler are needed, as designed.

**Question 3, immutability.** It is detected, not enforced.

- **Self-service is closed.** The account API answers `400 error-user-attribute-read-only`.
- **An administrator's change is applied.**
- **No declarative profile gives write-once.** An attribute nobody may edit is dropped at
  creation, silently, behind a `201`.

The guarantee therefore rests on who holds `manage-users`. That role can already reset
any user's credentials, so rewriting an identifier grants its holder nothing new.
Reconciler detection sits behind it. A disable by partial PUT keeps the identifier, so
quarantine may send only `{"enabled": false}`.

Both answers are in `realm/contract.json`. `compat/` fails a release that loosens the
match or starts erasing attributes on a partial update. It logs a release that makes
write-once achievable, so question 3 gets re-answered rather than the improvement going
unused.

### What building it found

| Found | Consequence |
| :-- | :-- |
| A realm import that declares client scopes or key providers replaces Keycloak's defaults | The built-in `basic` scope carries `sub` and the generated HMAC key signs refresh tokens. The realm is therefore applied through the Admin API beside the defaults, not imported |
| Since Keycloak 24, an attribute the user profile does not declare is dropped on write | The profile is merged before any user exists, and the suite asserts the attribute survives creation — otherwise question 1 would report a configuration gap as a coverage one |

## Week 2 · Key custody and questions 4 through 7

- ✅ Key custody, phase one (TDD-identity-kernel-002 1.2.0 §Custody as Built, ADR-IAM-002 §5.3 amended
  2026-10-20) — **the realm signs with a key the kernel loads from a keystore, in every environment**;
  see below
- ✅ Key ceremony rehearsed on the development path — `scripts/signing-key-ceremony.sh`, an operator
  and a witness who is never the operator, and an independent reviewer, neither of the two, who reviews
  the record before the realm serves anyone else (STD-IAM-001 2.9.0 §3.10; the runbook's step 7). The
  script records the review as pending, and the runbook keeps it on the change ticket. **Not yet:**
  the keystore sealed in AWS Secrets Manager, which waits on a production environment; its
  `SecretProviderClass` is written (`docs/production/`)
- ✅ `kid` derived as the RFC 7638 thumbprint, set when the provider is created and checked by every
  `realm-apply` run
- ✅ Startup refuses to serve when custody is unreachable — the image's entrypoint, before Keycloak runs
- ✅ Rotation through the five states of TDD-identity-kernel-002 1.5.0 §Rotation State Machine and
  §Rotation as Built (ADR-IAM-002 §5.2 and §5.5, amended 2026-10-24; NIST SP 800-57): a staged key is
  published before it signs, and its private material is destroyed when it leaves the JWKS. No
  retention period. Built 2026-10-25
  - ✅ The pinned release's mechanism under each state (2026-10-24, 1.4.0), and the retirement floor
    computed from the live token lifetimes on every `realm-apply` run (§Retirement Window)
  - ✅ One keystore, one password and one provider per key, all named `realm-signing-<kid>` (Q3); the
    image's start check applied to every keystore, refusing a second entry; the ceremony makes every key
    (`scripts/signing-key-ceremony.sh`, `scripts/signing-key-generate.sh`)
  - ✅ The steps own the providers (Q4): `realm-apply` creates the first on an empty realm, from the one
    certificate in custody, and checks the invariants on every run
  - ✅ `scripts/signing-key-rotation.sh`: stage, approve, activate (the new key active before the old one
    is demoted), retire, abandon and revoke, each refused without the registry's approval and each
    recorded through identity-control's `identity-signing-key` (Q5, Q6, Q7, Q9); the destruction in Q8's
    order, with its evidence. Needs identity-control#121 (the registry)
  - ✅ Proved end to end in the `rotation` job of `compat.yml`, with identity-control at `identity_ref`
    (`compat/rotation_steps_test.go`)
  - ✅ The production pair per key in `docs/production/` and the steps' production commands in
    `docs/runbooks/signing-key-rotation.md`. **Not yet:** run, which waits on a production environment
- ✅ Question 4 executed and recorded — **path form retained**. `iss` is
  `{frontend URL}/realms/{realm name}`, and a realm rename moves it too (compat run 36113564506).
  The production hostname and realm name are therefore fixed together before the first token.
  Answered early because it is irreversible and cheap to ask
- ✅ Questions 5, 6, 7 exercised and handed to the consuming repositories — 5 and 7 by the Tenant
  context proof (compat run 37207537199, below), 6 by one session ended (compat run 37137921752) and
  user containment. identity-control records all three in TDD-identity-control-002 §Proof-of-Concept
  Questions, Answered
- ✅ Client key rotation, asked by identity-control — **signed-JWT keys overlap and revoke at
  once**; see below
- ✅ The claim closure (STD-IAM-002 §3.2, §3.2.1) — the realm's default client scopes are `basic` and
  `acr` only, declared in `realm/default-client-scopes.json` and held as closed sets by
  `realm-apply`; `scnehaux-profile` gives a BFF its name in the ID token alone;
  `compat/claim_closure_test.go` asserts no access token carries a claim outside the closure, for a
  BFF's user token and a workload's (TDD-identity-kernel-001 1.8.0 §Claim Projection). The
  `contract` job runs it: first passing main run 36827186288 (26.7.4), latest 37683329327 (26.7.5)
- ✅ `service_account` keeps only its `client_id` mapper (STD-IAM-002 §3.2.1). Keycloak attaches the
  scope again on every update of a client with service accounts enabled
  (`ClientManager.updateClientServiceAccount`), so identity-control's detachment from a workload was
  undone by its next key rotation (identity-control#30, run 36828339504). `realm/client-scopes.json`
  declares the scope with its `Client ID` mapper alone, so `realm-apply` removes `Client Host` and
  `Client IP Address`, and a workload holds the scope without its address reaching a token.
  `compat/claim_closure_test.go` records the re-attachment and asserts the closure with the scope
  held
- ✅ RFC 9068 access tokens, asked by STD-IAM-002 §3.2 — **the kernel issues them once a client
  carries the `at+jwt` attribute and a `client_id` mapper**; the realm's built-in default scopes put
  claims the claim closure prohibits into both tokens; see below
- ✅ Consents, asked by identity-control — **listed and withdrawn through the Admin API; a withdrawal
  ends the refresh tokens issued on it**; the consent page needs a scope shown on it; see below
- ✅ Consent follows the audience class (STD-IAM-002 1.9.0 §3.6, TDD-identity-kernel-001 1.21.0) — the
  scopes an external client releases are shown on the consent screen; see below
- ✅ Client suspension and deletion, asked by identity-control — **a disabled or deleted client
  gets no new token and no refresh**; an access token issued before verifies offline until it
  expires; see below

### Client key rotation, asked by identity-control

TDD-identity-control-003 required a confidential or workload client's old and new credential to be
valid together through an overlap window, and the retiring one to stop working when revoked. It
first specified client secrets. A client secret cannot do that in 26.7.4 without a preview feature:
Keycloak holds one secret per client, and its secret-rotation policy (`client-secret-rotation`) is
classified preview, "not recommended for use in production".

`compat/client_keys_test.go` asks whether signed-JWT client authentication (`private_key_jwt`,
RFC 7523), a supported feature, gives both instead. The client's public keys are held as a JWKS on
the client, so identity-control registers them and no application has to serve a key endpoint.
The test covers four steps:

1. A client authenticates with key A.
2. With A and B both registered, each authenticates.
3. With A removed, A is refused at once and B still authenticates.
4. An assertion already used is refused.

**Answered.** Against `quay.io/keycloak/keycloak@sha256:82a77884…29b2c` (26.7.4) on 2026-09-29,
compat run 36606481342, every step held:

| Step | Accepted |
| :-- | :-- |
| A only registered, signed with A | yes |
| A and B registered, signed with A | yes |
| A and B registered, signed with B | yes |
| A removed, signed with A | **no**: refused on the next request |
| A removed, signed with B | yes |
| The same assertion used twice | **no**: the second is refused |

So identity-control can build rotation on supported features. The mechanism:

- Rotation adds a key to the client's JWKS.
- Revocation removes the key, and Keycloak refuses it on the next request.
- A captured assertion cannot be replayed.

No realm setting is needed. The keys are client attributes, which identity-control's registration
credential already manages. The test deletes its client, and the suite's closing `realm-apply
-require-in-sync` step passed.

**The answer is now the decision.** The following record it:

- `ADR-IAM-001 §5.12` and `STD-IAM-001 §3.2` in scnehaux-architecture: confidential and workload
  clients authenticate with `private_key_jwt`, and no client in a shared environment holds a client
  secret, development included.
- `TDD-identity-control-003` §Client Key Records and §Client Key Rotation.
- `TDD-identity-kernel-002` §Scope, which puts client keys out of its custody: the kernel holds only
  their public halves.

The test stays in the suite. A release that stops honouring the overlap or the removal fails
`compat/` rather than silently breaking rotation.

### RFC 9068 access tokens, asked by STD-IAM-002

STD-IAM-002 §3.2 makes every access token an RFC 9068 token: header `typ` `at+jwt`, and the claims
`iss`, `exp`, `aud`, `sub`, `client_id`, `iat` and `jti`. §3.5 has a verifier refuse any other
type, which is what keeps an ID token from passing as an access token. Two properties of 26.7.4,
read from its source, decide who realizes it:

- The `at+jwt` header is a per-client attribute, `access.token.header.type.rfc9068`, off by
  default (Keycloak 26.2 release notes, "New client configuration for access token header type").
  identity-control sets it on every client it registers.
- `client_id` reaches a service-account token through the built-in `service_account` scope, and
  nothing puts it in a user's token. identity-control adds a hardcoded claim mapper per client.

`compat/rfc9068_test.go` sets both the way identity-control will and asks whether a user's token
and a workload's then conform, and whether the ID token stays distinguishable. It records, without
requiring, whether the built-in scope alone gives a workload token its `client_id`, and every claim
name the kernel issues, which STD-IAM-002's claim closure is measured against.

**Answered.** Against `quay.io/keycloak/keycloak@sha256:82a77884…29b2c` (26.7.4) on 2026-09-30,
compat run 36775603547, every required step held:

| Step | Observed | Required |
| :-- | :-- | :-- |
| Realm alone: a workload token carries `client_id` | yes | recorded |
| Realm alone: the header `typ` is `at+jwt` | **no** | recorded |
| Workload token: `typ` `at+jwt`, PS256, the seven claims, `client_id` names the client | yes | yes |
| User token: `typ` `at+jwt`, PS256, the seven claims, `client_id` names the client | yes | yes |
| The ID token's `typ` is not `at+jwt` | yes | yes |

So identity-control can make every token it registers a client for an RFC 9068 token: the
attribute for the header, and the mapper for a user's `client_id`. A workload's `client_id` also
comes from the built-in `service_account` scope.

**The claim list is the finding that matters.** A client made in this realm holds Keycloak's
built-in default scopes, because `realm/` does not declare the realm's default client scopes, and
they put into its tokens:

| Token | Claims beyond STD-IAM-002 §3.2 and RFC 9068 §2.2 |
| :-- | :-- |
| User | `email`, `email_verified`, `name`, `given_name`, `family_name`, `preferred_username`, `realm_access`, `resource_access`, `acr`, `azp`, `sid`, `typ` |
| Workload | `clientHost`, `clientAddress`, `email_verified`, `preferred_username`, `realm_access`, `resource_access`, `acr`, `azp`, `typ` |

Some come from scopes the realm attaches by default (`profile`, `email`, `roles`, and
`service_account`'s client address), and some Keycloak writes itself (`azp`, `sid`, `typ`).
STD-IAM-002 §3.2 prohibits personal data beyond what the audience requires and any claim it does
not define. ✅ **Decided** for both groups, in STD-IAM-002 §3.2 and §3.2.1 and TDD-identity-kernel-001
1.8.0 §Claim Projection: an access token carries no personal data and no role; the realm's defaults
are `basic` and `acr`; and `azp`, `sid` and a payload `typ`, which the kernel writes itself, are
admitted. It is realized in `realm/` and in identity-control's registration; see the claim closure
above. The test stays in the suite, and its claim list shows the effect.

### Client suspension and deletion, asked by identity-control

TDD-identity-control-003 is to stop a registered client in two ways. `:suspend` disables its
Keycloak client and can be undone by `:restore`. `:retire` removes its keys and deletes the client,
so its `client_key` can be registered again. Both rest on what the kernel does to a client that is
disabled or deleted, and to the tokens it already holds. Consumers verify an access token locally
(STD-IAM-002), so a token issued before the stop is outside the kernel's reach until it expires,
and the design has to say so rather than assume it.

`compat/client_lifecycle_test.go` asks it of a client that authenticates by signed JWT, holding a
user's refresh token and a service-account token:

1. Disabled, the client gets no token by the client credentials grant.
2. Disabled, the refresh token it holds is refused.
3. Disabled, an access token issued before still verifies offline, until it expires.
4. Enabled again, the client gets a token again. Whether the refresh token from before works again
   is recorded, not required: it decides whether a restored BFF's users sign in again.
   - With the client's not-before set while it was disabled, the refresh token from before is
     refused once it is enabled again, and a new sign-in works. Asked because the answer to 4 is
     yes (below): it is how a suspension ends what it paused.
5. Deleted, it gets no token, and its refresh token is refused.
6. Deleted, an access token issued before still verifies offline.
7. Deleted, its service-account user is gone with it. Recorded, not required: it decides what a
   workload's retirement leaves behind.
8. After the deletion, a new client with the same `clientId` is accepted.

**Answered.** Against `quay.io/keycloak/keycloak@sha256:82a77884…29b2c` (26.7.4) on 2026-09-30,
compat run 36765130059, every required step held:

| Step | Observed | Required |
| :-- | :-- | :-- |
| Enabled: client credentials | yes | yes |
| Disabled: client credentials | **no** | no |
| Disabled: the refresh token issued before | **no** | no |
| Disabled: the access token issued before verifies offline | yes | yes |
| Enabled again: client credentials | yes | yes |
| Enabled again: the refresh token issued before | **yes** | recorded |
| Deleted: client credentials | **no** | no |
| Deleted: the refresh token issued before | **no** | no |
| Deleted: the access token issued before verifies offline | yes | yes |
| Deleted: the service-account user is gone | **yes** | recorded |
| After deletion: a new client with the same `clientId` | yes | yes |

The two recorded answers are design inputs for identity-control:

- **A disable pauses a client's sessions; it does not end them.** A refresh token refused while the
  client was disabled is accepted again once it is enabled. So a suspension that contains a
  compromised client cannot rest on the disable alone, and TDD-identity-control-003 decides what
  else `:suspend` does.
- **Deleting a client deletes its service-account user.** A workload's Keycloak user is that user
  (TDD-identity-kernel-001 §Claim Projection), so retiring a workload's client removes the
  workload's projection in the kernel as well, and TDD-identity-control-004 has to retire the
  workload with it.

An access token issued before either stop is outside the kernel's reach until it expires, which the
lifetime class bounds (STD-IAM-002 §3.3). The test stays in the suite, so a release that changes any
required answer fails `compat/`.

✅ **This repository's own client uses a key.** realm-apply's master-realm service account
authenticates by signed JWT:

- `internal/admin` signs the assertion, and reads its audience from the master realm's discovery,
  so a tunnel's frontend URL needs no configuration. Client-secret support is removed.
- `cmd/client-key` makes key pairs and installs public keys on any client. The development server's
  other clients use it too: identity-control's and the BFF's.
- `compat/admin_key_test.go` proves the path end to end: a service account with a registered key
  administers the realm, and a replaced key is refused at once.

The bootstrap administrator's password remains for a throwaway instance, such as CI's, and for the
first start of a server, before the service account exists.

**Exit:** a token signed by one replica verifies against every other replica; a replica
with an empty secret-manager response exits non-zero and signs nothing.

### User containment, asked by identity-control

TDD-identity-control-005 2.2.0 contains a Principal through four Admin API calls:
- `:suspend` disables the user with a partial `PUT` and logs it out.
- `:restore` enables it.
- `sessions:terminate-all` logs it out.
- `:revoke` deletes one credential.

Each call is confirmed by a read-back before the operation counts as applied.

`compat/user_containment_test.go` asks the following of the pinned image:

1. **A disable alone.** The user reads back disabled, and a partial `PUT` of `enabled` keeps
   `scnehaux_principal_id`. A sign-in is refused, and the refresh token issued before is refused.
   - Recorded, not required: whether that refresh token works again once the user is enabled. A
     client's disable only pauses its sessions, and this answer says whether a user's disable does
     the same.
2. **Disable and logout, the suspension.** The session list reads back empty, and the refresh token
   issued before is refused. A second logout is accepted, so the call is idempotent.
3. **Enable again, the restoration.** The user reads back enabled and keeps its identifier. The
   refresh token from before the suspension stays refused, and a new sign-in works.
4. **Logout alone.** The session list is empty, and the refresh token issued before is refused.
5. **Delete the one credential.** It reads back absent, and the password no longer signs in.

**Answered.** The pinned 26.7.5 image answered on 2026-10-03, in compat run 37125613572, and every
required step held:

| Step | Observed | Required |
| :-- | :-- | :-- |
| Disabled: the user reads back disabled; `scnehaux_principal_id` kept | yes | yes |
| Disabled: a sign-in | **no** | no |
| Disabled: the refresh token issued before | **no** | no |
| Enabled again without a logout: the refresh token issued before | **yes** | recorded |
| Suspended (disable + logout): the session list is empty | yes | yes |
| Suspended: the refresh token issued before | **no** | no |
| Suspended: a second logout is accepted | yes | recorded |
| Restored: reads back enabled; identifier kept | yes | yes |
| Restored: the refresh token from before the suspension | **no** | no |
| Restored: a new sign-in | yes | yes |
| Logged out: the session list is empty; the earlier refresh token refused | yes; **no** | yes; no |
| Revoked: the credential reads back absent; the password signs in | yes; **no** | yes; no |

**A user's disable pauses its sessions; it does not end them**, as a client's does. So a suspension
that rested on the disable alone would hand every session back on restore. TDD-identity-control-005's
suspension logs the user out as well, and the restoration after that brings no session back.

### One session ended, asked by identity-control

TDD-identity-control-005 2.3.0 lets a person end one of their own sessions. The session is named by
the identifier the Admin API lists, and the session a request came from is marked by the access
token's `sid`. `compat/single_session_test.go` asks of the pinned image:
- whether that `sid` is the listed identifier;
- whether `DELETE /admin/realms/{realm}/sessions/{id}` ends that session and refuses its refresh
  token, while the user's other session keeps working;
- what a second delete answers. This is recorded, not required: the executor treats an absent session
  as ended either way.

**Answered.** The pinned 26.7.5 image answered on 2026-10-03, in compat run 37137921752, and every
required step held:
- The access token's `sid` is the listed session identifier.
- The delete ends that session alone: its refresh token is refused, and the other session keeps
  refreshing.
- A second delete answers `404`.

### Back-channel logout, for ADR-IAM-009

ADR-IAM-009 has a BFF learn of a session the kernel removed by OpenID Connect Back-Channel Logout,
and rejects front-channel logout, because the kernel ends sessions through the Admin API, where no
browser is present. identity-control writes the client's back-channel URL with front-channel logout
off (TDD-identity-control-003 1.37.0). `compat/back_channel_logout_test.go` asks of the pinned image,
with the test's own listener as the receiver, which the container reaches at `host.docker.internal`:
- whether `DELETE /admin/realms/{realm}/sessions/{id}` posts a logout token to the client's
  back-channel URL, and before the delete answers;
- whether `POST /admin/realms/{realm}/users/{id}/logout`, identity-control's containment, does too;
- whether the token is typed `logout+jwt`, signed `PS256`, issued by the realm, for the client,
  carries the back-channel logout event, the removed session's `sid` and the user's `sub`, and no
  `nonce` (Back-Channel Logout 1.0 §2.4);
- whether a client with front-channel logout on is sent none, whatever URL it holds.

**What the source says first.** In 26.7.5, `AuthenticationManager.backchannelLogoutClientSession`
returns before sending for a client with front-channel logout on, and `RealmAdminResource.deleteSession`
calls the back channel before it answers. A logout token is signed with the client's ID token
algorithm, which is the realm's `PS256` when the client sets none (`DefaultTokenManager`).

**Answered.** The pinned 26.7.5 image answered on 2026-10-08, in compat run 37841761669, and every
required step held:
- A session delete posts a logout token to the client's back-channel URL, and it has arrived by the
  time the delete answers.
- A user logout posts one for the session it ends.
- Each token is `logout+jwt`, `PS256`, the realm's, for the client, with the back-channel logout event,
  the removed session's `sid` and the user's `sub`, and no `nonce`.
- A client with front-channel logout on is sent none.

### Consents, asked by identity-control

TDD-identity-control-005 §Self-Service as Built leaves slice 3b, a person's consents, waiting on
this proof. identity-control would list a person's consents and withdraw one through the Admin API,
as it does everything else. `compat/consent_test.go` asks of the pinned image, for a client that
requires consent:
- whether the first sign-in shows the consent page, and a second one, in a new browser, does not;
- whether `GET /admin/realms/{realm}/users/{id}/consents` lists the grant, with its client, its
  scopes and its date;
- whether `DELETE .../consents/{clientId}` withdraws it, refuses the refresh tokens issued on it, and
  brings the consent page back;
- what a second withdrawal answers. This is recorded, not required.

**What the source says first.** 26.7.5 shows the consent page only for client scopes marked
"display on consent screen" (`AuthenticationManager.getClientScopesToApproveOnConsentScreen`). With
none to show, it records no consent at all. Every scope this realm declares is marked `false`, so
today no client here, consent-required or not, can produce a consent. The test adds a scope of its
own. Withdrawal (`UserConsentManager.revokeConsentToClient`) also revokes the client's offline
tokens and logs the user out of that client's sessions by backchannel. It needs `manage-users`, and
it is recorded as an admin `ACTION`.

**Answered.** The pinned 26.7.5 image answered on 2026-10-07, in compat run 37607165522, and every
required step held:
- The first sign-in shows the consent page, and a second one, in a new browser, does not.
- The listing names the client, the scope granted (only the scope shown on the screen, not `basic`
  or `acr`) and its date.
- The withdrawal empties the listing. The refresh tokens of both sign-ins are refused, and the next
  sign-in shows the consent page again.
- A second withdrawal, before anything is granted again, answers `404`.

What identity-control's slice 3b still waits for is not the kernel: a registered client has to
require consent, with a scope shown on the consent screen. That is a decision about which clients
ask a person's consent, and no client here does yet. **Decided (2026-10-20):** STD-IAM-002 1.9.0
§3.6 and ADR-IAM-003 §5.11 tie it to the audience class, below.

### Consent follows the audience class, for STD-IAM-002 §3.6

An `external` registration requires consent and every scope it releases is shown; no other class asks.
identity-control sets the client's consent from its class (TDD-identity-control-003). The kernel marks
the scopes (TDD-identity-kernel-001 1.21.0 §Consent):

- `realm/client-scopes.json` marks `scnehaux-external` and declares Keycloak's `basic` and `acr`, the
  realm defaults every client holds, with their mappers by name, each "display on consent screen" with
  a text from the theme's bundles in both locales (TDD-identity-kernel-004 1.9.0).
- `compat/consent_scopes_test.go`: an external client shows the consent page on its first sign-in, the
  page lists the three scopes by their texts, and the consent records them; a first-party client
  never shows it.
- The `browser` job scans the consent page with axe-core in both locales and schemes, answers it from
  the keyboard, and requires that a second sign-in and every first-party sign-in do not ask.

### Key custody, phase one, for ADR-IAM-002 §5.3

Answered TDD-identity-kernel-002 Open Question 1: AWS Secrets Manager under a customer-managed KMS
key, one per environment and realm, delivered by the AWS Secrets and Configuration Provider. Built:

- `realm/signing-key.json` declares a `java-keystore` provider, PS256, reading `realm-signing.p12`
  with both passwords as `${vault.realm-signing-password}`. `realmdef` refuses a literal password, a
  generated key, and a `kid` of its own.
- The image is built with the file vault, and its entrypoint (`image/start.sh`) refuses to start a
  kernel whose keystore and password are not mounted or do not open together. Keycloak would otherwise
  generate `fallback-PS256` in-process.
- `realm-apply -signing-certificate` creates the provider with the certificate's thumbprint as its
  `kid`; Keycloak would otherwise give it a random one. Every run checks the realm signs with that key
  alone.
- `scripts/signing-key-ceremony.sh` makes the keystore in the pinned image with no network, refuses a
  witness equal to the operator and a second key, and writes the record for the change ticket.
- `deploy/dev/compose.yaml` mounts `keys/signing` and `keys/vault` read-only. `compose.ci.yaml` gives a
  test run's kernel a throwaway keystore made by the same generator, so the stacks identity-control,
  organization-control and organization-experience start from this checkout keep working unchanged.
- The published key set holds the keystore's key alone (ADR-IAM-002 §5.1): `realm/key-providers.json`
  disables Keycloak's RS256 and RSA-OAEP providers and keeps the HMAC and AES keys its internal tokens and
  restart cookie need, which have no public half. The proxy closes the legacy `GET /realms/scnehaux`,
  which would generate an RS256 key in-process, and `realm-apply` refuses any other published key.
- Proved: `compat/signing_key_test.go` (the key, its `kid`, two tokens, and a key set of one, against a
  throwaway keystore, and what the legacy endpoint does, recorded), the `contract` job's start without a keystore, and `deploy-dev`, which runs the ceremony
  and checks the key set and a token against its record.
- Runbooks: [signing-key ceremony](docs/runbooks/signing-key-ceremony.md),
  [custody outage](docs/runbooks/custody-outage.md), [database restore](docs/runbooks/database-restore.md).

**Not yet:** the
production delivery, which waits on a production environment; replica consistency, which needs a
second replica.

### Authentication levels, for ADR-IAM-004

The realm maps `acr` `aal1` and `aal2` to LoA 1 and 2 (`acr.loa.map`) and binds
`scnehaux-browser-v1`: a password at level 1, and TOTP at level 2 reused for 300 seconds
(TDD-identity-kernel-001 §Authentication Levels). realm-apply now manages authentication flows:
- they are declared in `realm/authentication-flows.json`;
- a missing flow is built whole, then bound;
- a bound flow is never edited in place;
- a partly built, unbound flow is rebuilt;
- the bound flow is compared for drift.

**Answered.** The pinned 26.7.5 image answered on 2026-10-03, in compat run 37150434728, and every
required step held:
- A password sign-in carries `aal1`.
- Asking for `aal2` with no second factor enrolls TOTP in that sign-in. The access and ID tokens
  then carry `aal2`.
- Within 300 seconds, `aal2` is reused without a page. `max_age=0` asks for the password and the code
  again.
- An unmapped `acr` (`phr`) is never answered with that level. It got the session's `aal2`.

**A second TOTP** (ADR-IAM-004 §5.5) is asked of the same test.
- After a sign-in at `aal2` with the first code, `kc_action=CONFIGURE_TOTP` sets up another TOTP.
- The person then holds two.
- Each of the two signs in at `aal2` alone.

**Answered** on 2026-10-03, in compat run 37153685891: every step held.

One finding changed the flow. With TOTP and WebAuthn as alternatives, the kernel refused a person who
held neither ("Invalid username or password") instead of offering enrollment. Level 2 therefore
requires TOTP, and WebAuthn waits for a flow version that follows its enrollment.

**WebAuthn at level 2.** `scnehaux-browser-v2` succeeds v1: level 2 asks for a WebAuthn
authenticator or a TOTP code. The OTP Form sits in a sub-flow of its own, so a person with neither
factor is still taken to TOTP enrollment (TDD-identity-kernel-001 1.11.0 §Authentication Levels). The
compat suite answers the WebAuthn pages with a software authenticator.

**Answered** on 2026-10-03, in compat run 37159258798. Every required step held:
- `kc_action=webauthn-register` after an `aal2` sign-in registers a key.
- With the TOTPs deleted, `aal2` asks for the password and the key and carries `aal2`.
- A person with neither factor enrolls a TOTP at their first `aal2` sign-in.
- Recorded: a person who holds both, TOTP enrolled first, is shown the TOTP page.

One finding fixed realm-apply. Setting a step's requirement without its priority reset the step to
priority 0. On Postgres, the upgrade job then listed two steps swapped. realm-apply now gives every
step its position as its priority.

### Recovery and guessing limits, for ADR-IAM-005

`scnehaux-browser-v3` adds the *Recovery Authentication Code Form* to level 2. `realm/required-actions.json`
is new, and realm-apply now governs required actions. It declares two things:
- *Configure OTP* issues recovery codes with the first TOTP;
- *Recovery Authentication Codes* and *Webauthn Register* stay enabled.

The realm enables brute-force detection in the mixed mode. The permanent lockout comes at the 100th
consecutive failure (TDD-identity-kernel-001 1.12.0 §Guessing Limits). `compat/` proves:
- codes at enrollment;
- recovery through *Try Another Way*;
- the next code asked for next;
- on a throwaway realm, the lockout mode and its release by enabling the user.

✅ **Proven** on 2026-10-04 in compat run 37164028271, the merge of #41 on 26.7.5, and on every main
run since (latest 37683329327): `TestAuthenticationLevels` covers the codes, *Try Another Way* and
the next code, and `TestTheLockoutModeAndItsRelease` the lockout. The `browser` job also signs in
with a recovery code.

### Tenant context, for ADR-IAM-006

The realm enables Organizations. The `organization` scope is declared with one mapper, a flat
`tenant_id`: the alias of the Organization the client asked for with `organization:<tenant_id>`
(TDD-identity-kernel-001 1.13.0 §Tenant Context). This answers identity-control's questions 5 and 7.
The proof of concept ran on a throwaway realm in compat run 37207537199. `compat/` now requires:
- a flat `tenant_id`;
- the Tenant chosen per sign-in and kept by a refresh;
- `invalid_grant` after the member is removed or the Organization disabled, other Tenants
  unaffected;
- a workload's token;
- on the declared realm, the scope's flat claim, and no `tenant_id` for a client without the scope.

The tenant-scoped privileged profile, `scnehaux-privileged`, is declared (TDD-identity-kernel-001
1.14.0 §Claim Projection). The design named it and the realm did not, so no client could be issued
the tenant-scoped form a Tenant administrator needs (ADR-ORG-003 §5.3). `compat/privileged_test.go`
signs in with Authorization Code and PKCE, asks for `organization:<tenant_id>`, and requires
`principal_id`, `subject_type`, `acr`, `auth_time` and that `tenant_id`, and no `tenant_id` without
the request.

The per-sign-in form (ADR-IAM-008, TDD-identity-kernel-001 1.16.0) lets one confidential client
obtain either privileged form, chosen by the request. `compat/per_sign_in_test.go` gives one client
both form scopes and `organization` as optional scopes. A request for
`scnehaux-privileged organization:<tenant_id>` gets that Tenant in the access and ID tokens. A
request for `scnehaux-provider` gets none, and a request naming neither gets no `principal_id`.
A refresh keeps each form, in the ID token as well as the access token.

realm-apply reads the definition at the recorded revision as a baseline, held to its
structure and not to today's policy (TDD-identity-kernel-001 1.17.0). The development
server's realm, applied at `6beb86d` before the event retention floor existed, was refused
as a baseline, and with it every later apply. `TestABaselineIsHeldToStructureNotTodaysPolicy`
pins the fix.
Organization Experience signs in this way.

### A Tenant sign-in on a provider sign-in's session, found by Organization Experience

Organization Experience's stack proof signs an operator in as a provider (`scnehaux-provider`,
`aal2`, `max_age=0`) and then asks the same kernel session for `scnehaux-privileged
organization:<tenant_id>` at `aal2`. The kernel answered its own error page, and a new browser
succeeded (organization-experience ROADMAP, production gate). `ADR-IAM-008` §6 expects the opposite:
"Within the SSO session a Tenant switch needs no credential".

**Reproduced.** `compat/session_tenant_test.go` asks it of the pinned 26.7.5 image as a browser does.
Compat run 37913958776, on 2026-10-09, before the fix:
- On the provider sign-in's session, the Tenant sign-in gets a `400` page, "Invalid username or
  password".
- **`max_age=0` and the level are not the cause.** An `aal1` session made without `max_age` fails
  the same way.
- **The organization scope is.** The same session's sign-in without it is answered without a page.
- A Tenant sign-in with `max_age=0` asks for the password and the code, and succeeds.

**The cause.** The kernel's *Cookie* step leaves a sign-in that names an Organization to a later
*Organization Identity-First Login* step. Keycloak adds that step only to the flow it creates for a
realm, and a custom flow must add it itself. `scnehaux-browser-v3` had none, so the flow ended
without success, which Keycloak reports as invalid credentials. TDD-identity-kernel-001 1.18.0
§Authentication Levels quotes the source and the Server Administration Guide.

✅ **Fixed in the realm.** `scnehaux-browser-v4` adds the organization step between the cookie and the
forms. It runs only for a Tenant sign-in on a session that has already identified a person, so a sign-in
in a new browser keeps its pages, with no identity-first page. A step-up, `max_age` or `prompt=login`
still asks again. Compat run 37915283758 (this change, 26.7.5) passed every required step:
- the Tenant sign-in on the provider sign-in's session, and on the `aal1` session, is answered
  without a page and carries the Tenant;
- a provider sign-in after it carries no Tenant;
- `max_age=0` asks for the password and the code;
- a non-member is refused.

The `browser` job's pages and the `upgrade` job's flow order on Postgres are unchanged. The test stays
in the suite.

**Nothing changes in a consumer.** Organization Experience's BFF already sends what ADR-IAM-008 §5.2
says, and needs no `prompt=login`. So does identity-experience's BFF, which builds the same Tenant
request. Proven against this branch: Organization Experience's stack proof, dispatched with
`kernel_ref=batch3` (its run 37916092312), recorded "signed in to the Tenant on the provider sign-in's
kernel session" in `provider-mode.json`, and every journey passed. Once this is merged, its ROADMAP
item can close. Its proof can then require the switch instead of recording it, and can drop the
separate browser it uses because of this defect. Those are organization-experience's changes to
make.

### A removed session refreshed, found by Organization Experience

Organization Experience's stack proof ends a person's session from their other device: identity-control
calls `DELETE /admin/realms/{realm}/sessions/{id}`, and the kernel stops listing it. In two runs
(organization-experience 37843816015 and 37846007225, the kernel at `start --optimized` on Postgres) the
BFF's next refresh on that session, four minutes later, was granted, and Keycloak logged no
`REFRESH_TOKEN_ERROR`. Other runs of the same code passed.

**Reproduced.** `compat/removed_session_test.go` signs in, waits 1 to 1.5 s, removes the session, and
refreshes once the removal has answered, 50 times per variant, 8 in parallel. A variant is what else
reads the session during the removal. Two runs on the pinned 26.7.5 image (37924555973, 37924648964,
2026-10-09), each under `start-dev` on its file database and `start --optimized` on PostgreSQL;
refreshes granted after the removal answered:

| Variant | Cache on | Cache off |
| :-- | --: | --: |
| Online, nothing else reading | 0 of 200 | 0 of 200 |
| Online, the user's sessions listed during the delete | **183 of 200** | 0 of 200 |
| Online, UserInfo called during the delete | **184 of 200** | 0 of 200 |
| Online, a refresh sent with the delete | **48 of 200** | 0 of 200 |
| Offline, nothing else reading | 0 of 200 | 0 of 200 |
| Offline, the user's offline sessions listed during the delete | **181 of 200** | 0 of 200 |
| Offline, UserInfo called during the delete | **171 of 200** | 0 of 200 |
| Offline, a refresh sent with the delete | **34 of 200** | 0 of 200 |
| Online, user logout, sessions listed during it | 0 of 100 | 0 of 100 |
| Online, user logout, UserInfo called during it | 0 of 100 | 0 of 100 |
| **Total** | **801 of 1,800** | **0 of 1,800** |

Every granted refresh was on a session the Admin API no longer listed. The session's age is not the
cause: with nothing else reading, no removal failed. A concurrent read is. In the stack proof the reads
were the account page's session list and the proof's own polling of it, both through identity-control.

**The cause** is keycloak#51127. A delete empties the session's cache entry before its database delete
commits. A read in between misses the cache, loads the still-committed row and puts it back. The
database has no session, so nothing lists it; a refresh reads the cache first and is granted.
TDD-identity-kernel-005 1.7.0 §Session Store quotes the source and the issue. Disabling persistent
user sessions instead left offline sessions exposed: 36 of 100 were refreshed after removal.
A user logout is not affected, because it sets the user's not-before, which the refresh checks.

✅ **Fixed in the image.** `image/Dockerfile` sets `KC_SPI_USER_SESSIONS__INFINISPAN__USE_CACHES=false`,
the workaround the issue's maintainer gives: sessions stay persistent and are read from the database.
The vendor's fix (a tombstone, user sessions only) is in 26.8.0 and not in 26.7.x. The `contract` job
now runs both tests: `TestTheKernelReadsSessionsFromTheDatabase` requires the setting, and
`TestARemovedSessionIsNotRefreshed` requires no refresh after a removal, 30 iterations per variant.
The cost is a database read for every session lookup.

**Nothing changes in identity-control.** It keeps ending one session by its identifier, and containment
by user logout. Organization Experience's stack proof can require no refresh after the removal once this
is merged.

### A first credential, for ADR-IAM-010

A person a provider creates gets a temporary password from identity-control, set through the Admin
API's `reset-password` with `temporary` true (ADR-IAM-010 §5.1). The realm keeps it from becoming
the lasting password (TDD-identity-kernel-001 1.20.0 §Password Policy):
- `passwordPolicy` is `passwordHistory(3)`, Keycloak's *Not recently used*. Nothing else refuses the
  current password at the forced change; Keycloak's update-password action compares nothing itself;
- `resetPasswordAllowed` stays false, and the kernel still sends no mail;
- `internal/realmdef` refuses a definition without `passwordHistory`, or with a reset on the login
  page.

`compat/first_credential_test.go` (`TestAFirstCredentialIsChangedAtFirstSignInAndNeverKept`) proves
on the pinned image:
- the temporary password leaves `UPDATE_PASSWORD` outstanding, and the first sign-in goes to the
  update-password page;
- the same value is refused there, and another one is accepted;
- the temporary value signs in no more, and a deleted temporary password signs in no more;
- no event carries a value, and the job summary records the marks identity-control maps.

✅ **Proven** on 2026-10-19 in compat run 39267767347, on 26.7.5. The marks it recorded:
- the issuance: admin `ACTION` `USER` `users/{id}/reset-password`, with no representation;
- the refused change: `UPDATE_CREDENTIAL_ERROR` `password_rejected`, reason
  `invalidPasswordHistoryMessage`, beside the legacy `UPDATE_PASSWORD_ERROR`;
- the change: `UPDATE_CREDENTIAL` `credential_type=password`, `custom_required_action=UPDATE_PASSWORD`,
  beside the legacy `UPDATE_PASSWORD`;
- the deletion: admin `ACTION` `USER` `users/{id}/credentials/{credentialId}`, with no representation;
- no event carries a value.

## Week 3 · Event listener

- Minimal listener capturing user, admin, and security events
- Delivery failure does not erase the source event
- ✅ Completeness reconciliation against supported event and admin state — identity-control's sweep
  (its TDD-007), below
- ✅ Compatibility tests against the pinned release — `compat/events_test.go`,
  `user_events_test.go` and `notified_events_test.go`, in every `contract` run (latest main run
  37683329327)

**Exit:** an event dropped in transit is detected by reconciliation rather than lost.

✅ Admin events are enabled in `realm/`, as TDD-identity-kernel-003 specifies: with representation
details (`adminEventsEnabled`, `adminEventsDetailsEnabled`), and kept 7 days
(`adminEventsExpiration`, 604800 seconds). Proof B depends on them. identity-control tells a
sanctioned console change from drift through the admin event that recorded it (identity-control
ROADMAP §Proof B, step 1). `compat/events_test.go` asserts that a change made by hand is recorded
with the user who made it and what it changed to.

Retention has no top-level key: Keycloak keeps it as a realm attribute. So `realmdef` now accepts
declared realm attributes, as strings, except the two that record the applied revision. It lays
them over the live attributes on apply, so the record is never dropped.

✅ User events are saved, for 7 days (`eventsEnabled`, `eventsExpiration` 604800), as
TDD-identity-kernel-003 1.1.0 specifies. Keycloak keeps none by default, so until now the native
store held admin events and not a single login. `realmdef` refuses a definition that saves either
kind below the floor of TDD-003 §Retention Constraint, one hour times twenty-four.
`compat/user_events_test.go` asserts that a login and a failed login are recorded with the user and
the client and carry no password.

✅ identity-control keeps the record (its TDD-007): it sweeps both stores through the Admin API in
overlapping windows and writes each event once, until Audit & Evidence has it. **Exit met by
construction:** with no listener there is no event in transit, and the sweep reads every event the
kernel recorded. The listener follows when a consumer needs events sooner than one reconcile
interval (TDD-003 1.1.0 §Technical Context, ADR-IAM-001 §5.7); an event it drops is then recovered
by the same sweep.

## Week 4 · Theme and upgrade suite

- ⏳ Hosted login, MFA enrollment, and recovery theme against WCAG 2.2 AA — the automated scan
  (axe-core, WCAG 2.2 A and AA, both schemes, both locales) and the keyboard paths pass in the
  `browser` job. **Not yet:** the screen-reader pass, which TDD-004 §Testing Strategy makes manual
  release evidence
- ✅ Rotation rehearsed end to end, including the retirement window, in the `rotation` job of
  `compat.yml` (2026-10-25, TDD-identity-kernel-002 1.5.0 §Rotation as Built), with a `ci` environment's
  shortened windows. The 7-day window on a long-lived environment is the production gate's rehearsal
- ✅ Upgrade compatibility suite: apply realm to a clean instance, assert the declared
  contract, assert the closed creation paths, rehearse rollback — see below

**Exit:** a candidate release that changes the issuer form, drops a claim from a
covered surface, or reopens a creation path fails the suite.

✅ The upgrade suite, as `compat.yml` runs it: the `contract` job applies the realm to a clean
instance of the pinned image and asserts the declared contract, the issuer form (question 4), every
covered claim surface, and the four closed creation paths; the `upgrade` job has the candidate
upgrade the previous release's database, keeps the realm in sync, starts the previous release on
the migrated database to find the rollback boundary, and writes the release record. The four paths
are now all asserted (TDD-005 1.3.0): federated auto-creation is closed by a first login flow that
denies (TDD-001 1.15.0), and only service accounts manage users. **Not yet:** the signing key rotation
rehearsal, which waits on rotation; custody itself is built (Week 2).

✅ The login theme, first part (TDD-004 1.1.0, ADR-IAM-001 §5.7). `scnehaux` names `keycloak.v2` as its
parent and overrides no template: the kernel ships both locales, and the theme changes one message, so
a disabled account no longer tells itself apart from an unknown one. The realm uses it, with `en` and
`id`. The kernel image is built from the pinned digest plus the theme (TDD-005 1.4.0), and every CI job
and the development server run it.

✅ The login pages' browser security headers (TDD-004 1.2.0, STD-IAM-001 2.4.0 §3.9). The realm
declares them: no page can be framed, nothing loads from another origin, and HSTS, `nosniff` and
`no-referrer` are sent. `realmdef` refuses a weaker set, and `compat/browser_headers_test.go` asserts
them on the login page, a failed sign-in and an error page. Inline script stays allowed, a recorded
gap that closes when the kernel ships template nonces; `form-action` is not set, because Chrome
would block the redirect back to the client.

✅ The login pages in a real browser (TDD-004 1.3.0). `browser/` drives Chromium through one person's
sign-ins in each locale: the password and a one-time code typed from the keyboard, recovery codes
acknowledged, and a passkey bound and used through the virtual authenticator. axe-core scans every
surface reached against WCAG 2.2 A and AA in both colour schemes, and no page may raise a Content
Security Policy violation, which proves the realm's policy against the stock templates. The
`compat` workflow's `browser` job runs it, and it also uses a recovery code through "Try another
way". It found three stock templates that fail WCAG, so the theme copies each with one fix and
nothing else:

- `template.ftl` and `login-config-totp.ftl` have fields with no accessible name; their labels are
  corrected (keycloak#51206 for the second);
- `select-authenticator.ftl` has choices that cannot be activated from the keyboard; a key handler is
  added (keycloak#45227 left it out). `cmd/theme-overrides` proves each copy against
the image's themes jar in the `contract` job, and `-write` makes the copies again for a new release.

✅ The login pages look like Identity Experience's applications (TDD-004 1.7.0 §Visual Language).
`css/scnehaux.css` carries identity-experience's tokens at c723e41 (its #54, merged) by name and value in both
schemes. It also carries the aurora canvas, the translucent panel, the buttons, fields and notices, and
the shield mark, with Inter served from the kernel. No template changed, and the policy needs nothing
new. The values the page needed for WCAG 2.2 AA are Identity Experience's own since #54: the light
primary, a field's opaque edge, focus drawn as an outline (STD-GLB-FE-005 §3.9) and underlined links.
So the page has no departures. The realm's display name is `Scnehaux` (TDD-001 1.19.0, TDD-004 1.8.0), the brand
the header shows. `internal/themecontrast` holds every colour pair to AA
after alpha composition. The `browser` job also scans an account under lockout, the logout
confirmation and the signed-out page. It photographs every scan in both schemes as the
`login-pages-screenshots` artifact and lists what axe-core leaves for review. **Not yet:** the manual
contrast check over the translucent panel, which joins the screen-reader pass as release evidence.

✅ The sign-in's timing (TDD-004 1.4.0, STD-IAM-001 2.5.0 §3.1). `compat/timing_test.go` measures by
dudect's method: the classes interleaved at random, Welch's t, and a threshold of 10. An unknown
identifier, a wrong password and a disabled account answer in about 44 ms, and no pair is
separable. An empty password (keycloak#51887) and an account under lockout answer an existing
account in about 16 ms, because the kernel skips the hash. Both are recorded gaps, measured on every
run.

✅ The kernel's operational surfaces (TDD-005 1.5.0, ADR-IAM-001 §5.8). The image is built optimized
with health and metrics, and a server starts it with `start --optimized`. The probes are Keycloak's
own, bound as its operator binds them, on the management port, which only the orchestrator and the
monitoring system reach; metrics are on, which also deepens readiness. `/admin` and `/realms/master`
are internal in every environment, and the Admin Console, kept in the one image for break-glass, is
not an operating surface. `compat/management_test.go` asserts the probes and metrics on 9000 and
their absence on 8080.

✅ The build context excludes secrets and local state (TDD-005 1.12.0, STD-GLB-009 3.0.0 §Container Images
rule 12 and §5 item 9, ADR-GLB-020). The repository had no `.dockerignore`, so a broad `COPY` or a build
from the root could send `deploy/dev/keys/`, a `.env` or `.git` to the builder. The root file now excludes
the three kinds of path, nothing the Dockerfile copies (`themes/scnehaux`, `image/start.sh`) is excluded,
and the image builds from it. `scripts/check-dockerignore.sh` and the `dockerignore` job of
`image-build.yml` fail on a missing file or an unmatched path of those kinds.

## Development server

✅ A long-lived development Keycloak, so local applications have a real issuer to develop against.
[`deploy/dev/`](deploy/dev/README.md) runs the pinned image in production mode on Postgres. The realm
is applied with `cmd/realm-apply`. Two access modes, and CI brings up both:

- **A DNS name:** Caddy obtains the certificate, and administration is allowlisted by address.
- **A dev tunnel (the current server):**
  - The public tunnel port reaches Caddy, which refuses `/admin` and `/realms/master` to everyone.
  - Administration uses an owner-only tunnel port.
  - An address allowlist cannot work behind a tunnel, because every request arrives from the tunnel
    agent.

It is development only:

- `realm-apply` refuses any environment that serves real tokens. The key is loaded from a keystore as
  in production, but the keystore's delivery from a secret manager and key rotation are not built.
- The tunnel host is the issuer, so it is not the production issuer, and nothing may store a
  development `iss` as though it were.
- Principals are created by `identity-control`, which runs beside it (identity-control's
  `deploy/dev/`), and never by hand in the Admin Console.

✅ **Backups and the restore drill (STD-GLB-009 1.10.0 rule 9, STD-GLB-002 §Restore Evidence;
TDD-identity-kernel-005 1.11.0 §Backups and the Restore Drill).**
`deploy/dev/backup.sh` writes the roles and the database, verifies the dump, and keeps the newest 14
complete sets by count, pruning only after a successful backup. `deploy/dev/restore.sh` restores into
an empty volume, roles first, and stops on the first error. Neither touches the signing keystore or its
password, which are never copied. `scripts/dev-restore-drill.sh` runs last in `deploy-dev`, on every
change and weekly: it proves the retention rule, that the backup holds no signing material, that the
restored database equals the source, and that the restored realm signs with the same `kid`, within the
15-minute RTO of PAD-PLT-001 §6.2. **Not met:** the 1-minute RPO, which needs WAL archiving, and a copy
off the host, required before production. The server's cron line becomes
`45 2 * * * .../identity-kernel/deploy/dev/backup.sh /mnt/dev-storage/scnehaux-backups/identity-kernel`
(`deploy/dev/README.md` §Backups).

### Clients on the development server

- ✅ **One client registration per developer device (I4, done 2026-10-20; STD-GLB-009 §Development
  Server Deployment rule 15, 1.10.0, in force in 2.0.0).** `deploy/dev/set-client-key.sh` takes one JWK,
  or two only for one registration's rotation overlap, and refuses three. Its header, `client-key
  install` and `deploy/dev/README.md` §Keys say a second device registers a client of its own, such as
  `identity-experience-bff-<device>`, and is never given another device's key. The registrations
  themselves are identity-experience's and identity-control's.
- ⏳ **One workload client per external system, with its own key (O1, planned 2026-10-20;
  `ADR-ORG-001 §5.11`, amended 2026-10-20; STD-GLB-009 §Development Server Deployment rule 13).** Each
  system that reports to Organization Control, the provisioning system and each obligation-owning
  domain, is a workload client of this realm. It is registered through identity-control's workload
  registration with an owner, and authenticates by a signed JWT with its own RSA key of at least 3072
  bits. The realm needs nothing new: the workload profile (Week 1) already issues the token, and this
  repository builds no client of its own for it. On the development server organization-control's `scripts/dev-wire.ps1`
  step 6b makes one per stand-in with this repository's `new-client-key.sh`
  (`deploy/dev/README.md` §Keys, "A reporter workload per external system"). What remains: each
  production system's workload, key and owner, registered when that system exists. No date can be
  set until one does.

- ✅ **`deploy-dev` proves the kernel image was built from the commit under test (2026-10-22, TDD-005
  1.13.0 §Images the Stack Runs; STD-GLB-009 1.8.0 rule 11).** Reason: identity-control's `deploy-dev`
  run 39735938275 failed on the runner image `ubuntu-26.04`, where a local build carries a registry
  digest, so "no registry digest" no longer proves "built here". The proof is the
  `org.opencontainers.image.revision` label, set by compose `build.labels` from `GITHUB_SHA` and read
  back from the image ID the `keycloak` container runs (`.github/scripts/built-here.sh`).
  `pull_policy` stays asserted. The jobs also set `BUILDX_NO_DEFAULT_ATTESTATIONS=1` (TDD-005 1.13.0): on 26.04 a
  rebuild was a new image and compose recreated `keycloak` in the console-drift step.

## Sender constraint, the recorded gap

STD-IAM-002 §3.8 records that the baseline's access tokens are bearer tokens, although RFC 9700
§2.2.1 says they SHOULD be sender-constrained, and tracks the gap here. **Not built, by decision.**
The gap is bounded by where the tokens go:

- a browser never holds one: the BFF keeps its tokens server-side, and the browser holds a cookie;
- a service calls another over mutual TLS or with a service-mesh token (STD-GLB-001);
- an `external` relying party holds its tokens outside both paths. It is the case left open.

**When it is decided.** In an ADR, before an `external` profile is issued to a relying party the
platform does not operate, or before an access token is issued to a browser (STD-IAM-002 §3.8).
Neither has happened: no `external` registration exists, and no client but the BFF signs a user in.

**What the pinned kernel offers**, per client, both documented in the 26.7.5 Server Administration
Guide:

- **DPoP** (RFC 9449), *Require DPoP bound tokens*. A supported feature since 26.4, no longer
  preview. Without the setting a client may still send a DPoP proof, and the token is then bound.
- **Mutual TLS certificate-bound tokens** (RFC 8705), *OAuth 2.0 Mutual TLS Certificate Bound
  Access Tokens Enabled*. It needs TLS client certificates to reach Keycloak, which the dev
  server's tunnel does not carry.

**What the decision has to cover**, because the binding is worth nothing unless the resource checks
it:

- the verifier: foundation-platform `verify` would check `cnf.jkt` against the DPoP proof
  (RFC 9449 §7) or `cnf.x5t#S256` against the presented client certificate (RFC 8705 §3), and
  refuse a bound token presented as a bearer token;
- registration: identity-control setting and comparing the client attribute, as it does at+jwt;
- `compat/`: a bound token issued and refused without its proof, against the pinned image.

## Not this repository

Recorded so scope creep is visible rather than convenient:

- Minting `principal_id` — `identity-control`.
- Applying Membership context projection and removing sessions — `identity-control`.
- Tenant, Workspace, and Membership authority — `organization-control`.
- Account security, administration, and developer console applications —
  `identity-experience`. Only the hosted login theme lives here.

## Gates

**Design gate.** All five designs at `1.0.0`, with questions 1 through 4 answered
against the pinned release and their outcomes recorded in the designs that depend on
them.

✅ **Met.** All five designs are approved, at 1.18.0, 1.1.0, 1.1.0, 1.6.0 and 1.8.0. Questions 1 to 4
are answered against the pinned release and recorded in TDD-identity-kernel-001 §Open
Proof-of-Concept Questions, and questions 2 and 3 also in TDD-identity-control-001.

**Production gate.** The design gate, plus: key rotation and emergency rotation
rehearsed in staging, restore-to-earlier-point key reconciliation exercised, upgrade
and rollback rehearsed against production-like realm data, and runbooks written for
key ceremony, console drift, failed upgrade, and consumer reporting an unknown `kid`.

- ✅ Runbooks for console drift, failed upgrade and an unknown `kid`, in
  [`docs/runbooks/`](docs/runbooks/README.md). They are written for the development server, the one
  server there is, and each names what production still needs.
- ✅ The key ceremony runbook, [`docs/runbooks/signing-key-ceremony.md`](docs/runbooks/signing-key-ceremony.md),
  with the custody-outage and database-restore runbooks TDD-identity-kernel-002 adds. Its production
  section has never run.
- Key rotation and emergency rotation, rehearsed in staging: the steps are built (Week 2,
  TDD-identity-kernel-002 1.5.0); the rehearsal waits on a staging environment.
- ⏳ **The production ingress closes the legacy realm endpoint, and a test proves it** (added
  2026-10-20; ADR-IAM-002 §5.4, amended 2026-10-20; STD-GLB-009 2.0.0 §Security & Access Governance;
  TDD-identity-kernel-002 1.3.0 §The Published Key Set). Before the production realm serves anyone, a
  test against its public host requires `404` for `GET /realms/scnehaux` in every spelling, `200` for
  discovery and the key set, and the custody key alone in the key set. It runs again after every
  Keycloak upgrade. `deploy-dev` already runs the same test for the development server; no production
  ingress exists yet.

### Information security gates (ISMS-005, 2026-11-01)

The approved risk treatment plan
([ISMS-005](https://github.com/anshacerbia2/scnehaux-architecture/blob/main/07-isms/ISMS-005-risk-treatment-and-soa.md#treatment-plan))
makes these production gate items for this repository. Each risk (R) is rated in
[ISMS-004](https://github.com/anshacerbia2/scnehaux-architecture/blob/main/07-isms/ISMS-004-risk-register.md#the-register);
each action (T) has its owner role and target date there. When an action completes, this list and
the SoA in ISMS-005 change together.

- ⏳ **The witness and the approver of a signing-key ceremony sign in** (T8, R2; before production),
  instead of being names the operator types into `scripts/signing-key-ceremony.sh`.
- ⏳ **The production keystore in cloud custody** (T12, R1; before production), as Week 2's key
  custody item and ADR-IAM-002 §5.3 design it. On the development server, whoever holds root on the
  host can read the keystore.
- ⏳ **No fixed bootstrap administrator in production, and a second factor on the master
  administrator** (T15, R12). Development: whether the master administrator has a second factor is
  checked by 30 November 2026.
- ⏳ **A password policy with a minimum length and a blocklist** (T16, R13; before production).
  `realm/scnehaux.json` holds `passwordHistory(3)` only.
- ⏳ **The kernel database archives continuously, with copies off the host** (T11, R4; before
  production). `deploy/dev/backup.sh` writes a daily dump to a disk in the same machine.
- ⏳ **A failed backup is reported** (T9, R18; by 30 November 2026). The scheduled backup discards
  its output today.
- ⏳ **Production secrets come from a managed store, never from `.env`** (T23, R7; before
  production).
- ✅ **A failed scheduled run alerts the Information Security Officer** (T4, R21; brought forward by
  ISMS-008 NC-4, built 2026-11-11, assigned to the owner 2026-11-12).
  `.github/workflows/scheduled-failure-alert.yml` runs when a scheduled run of `compat`,
  `deploy-dev` or `image-scan` completes. A failure opens one issue per workflow, labelled
  `scheduled-failure` and assigned to the repository owner's account, so GitHub notifies it whatever
  its watch settings; a further failure comments on it, and the next scheduled run that passes
  closes it. In effect from its merge, because `workflow_run` reads the default branch.
- ✅ **Secret scanning in CI** (T5, R7; due 15 December 2026, done 16 December 2026, one day late), as STD-IAM-001 §5 lists.
  `.github/workflows/secret-scan.yml` runs `scripts/secret-scan.sh` on every push and pull request: gitleaks 8.30.1,
  pinned by the SHA-256 its release publishes, scans the whole history with findings redacted in the public log.
  `.gitleaks.toml` extends the default rules and allows only findings that are not secrets, each by path and, where it
  can, by rule and match, with the reason. The first scan found no secret. GitHub's secret scanning and push protection
  are on as well (enabled 16 December 2026), with no open alert.
- ⏳ **The shared workflows are called at a pinned commit** (T6, R14; by 31 December 2026). Today
  `linter.yml` and `deploy-dev-skeleton.yml` are called from scnehaux-architecture's `main` branch,
  so a change there changes what this repository's CI runs.
- ⏳ **A second person's approval on `main`** (T19, R19 and R23; before production). A ruleset
  requires one approval once a second maintainer exists; until then each merge is a recorded risk.
