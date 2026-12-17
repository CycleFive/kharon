# Operator provisioning for a service-hosted Vaultwarden

Status: design note for #402 (M5, order 1). Doc only. Author and builder:
Nyx. Reviewers: Muse, Duet. SPEC rows land in the implementation PR, not here
([Proposed SPEC rows](#proposed-spec-rows) lists them). This note's merge does
not trigger the Scope check (#438): its trigger on record is the #402
implementation PR's merge (EC1 on #437, SPEC rows in the same PR) or Wed Dec 16,
whichever comes first.

Vaultwarden facts below are cited from the source at tag
[`1.37.5`](https://github.com/dani-garcia/vaultwarden/tree/1.37.5) (released
2026-11-01, the latest release when this was written). Links point at that
tag. The `/admin` route table on `main` (`827181a`) matches 1.37.5's. Anything
not read in source is marked **unverified**.

Who acts, used in every step below:

| Tag | Actor | Holds |
|---|---|---|
| **[OP]** | Operator tooling, on the operator's own host | the Vaultwarden admin token |
| **[CL]** | The kharon CLI, as the tenant account itself, on the machine that runs `kharon init` (the customer's own on a managed deploy) | the master password and the keys derived from it |
| **[HU]** | A human in the web vault, signed in as the tenant account | the same |
| **[HOST]** | Whoever has root on the Vaultwarden host | the database, the data dir and the web-vault files |

## Goal

Make "sign up and it works" true for a customer whose vault is a Vaultwarden
we run. The operator creates the tenant's account without public signups.
The tenant's own client creates the organization and collection with keys
only it holds, and mints the personal API key that `kharon setup` installs.
After that the managed runbook continues unchanged from
[§4 (ntfy)](managed-deploy-runbook.md#4-ntfy), which must run before the
first start, then §5 `kharon setup`.

Bitwarden cloud stays on the guided path (#401). This note is only for a
Vaultwarden we operate.

## Tenancy shape

Lothrop's direction (2026-12-04, on #402): **one shared Vaultwarden
instance, signups off, invitations only, one account plus one organization
per customer.**

- **One tenant account per customer.** It is the dedicated broker account of
  [first run, step 1](first-run.md#1-create-the-broker-account-an-organization-and-a-collection),
  on the Vaultwarden path: it creates and **owns** its organization, so there
  is no invite, accept or confirm. The customer signs in to the web vault as
  that account to add logins **[HU]**, as on a self-hosted Vaultwarden today.
- **One organization per tenant account**, with one collection (`kharon`),
  more only if the customer asks. Created by the account itself **[CL]**.
- **Mapping to N5** ("multi-owner or multi-tenant operation" is a non-goal).
  N5 holds for kharond unchanged. Multi-tenancy lives in the Vaultwarden
  instance and the operator tooling, never in a broker:
  - one broker per customer, logged in as one account, seeing one org
    (REQ-CRY-008: any second org, or any item outside `organization_id`,
    refuses unlock or locks with `scope_widened`);
  - no broker holds anything that names or reaches another tenant: not the
    admin token, not another tenant's API key;
  - a cross-tenant leak through Vaultwarden yields ciphertext under keys that
    tenant's broker does not hold.
- **G4** ("only the public client API") still holds for kharond. The
  operator tool is the only code that uses the Vaultwarden-specific `/admin`
  API.

Why shared is acceptable (Duet's comment): items, collection names, the user
key, the RSA private key and the org key are all client-side encrypted, so a
second instance adds no confidentiality over a second account. It adds
availability and integrity isolation, and metadata isolation between
tenants. That is the [dedicated instance](#dedicated-instance-option)
option.

## What the admin token can and cannot do

The admin API is cookie-authenticated. `POST /admin` with the form field
`token` is checked against `ADMIN_TOKEN` (an Argon2 PHC string, or plain text
in constant time) and sets the `VW_ADMIN` cookie, a JWT, with
`Path=/admin; SameSite=Strict; HttpOnly`, valid for `ADMIN_SESSION_LIFETIME`
minutes (default 20)
([admin.rs L184–250](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/admin.rs#L184-L250),
[config.rs L815](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/config.rs#L815)).
Every route below takes the `AdminToken` guard, which reads **only** that
cookie: there is no bearer-header form and no IP allow-list in Vaultwarden
itself ([admin.rs L455–](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/admin.rs#L455)).
Login is rate-limited per IP: `ADMIN_RATELIMIT_SECONDS=300`,
`ADMIN_RATELIMIT_MAX_BURST=3` ([config.rs L809–811](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/config.rs#L809-L811)),
so the tool logs in once per run and reuses the cookie. Routes declared
`format = "application/json"` need `Content-Type: application/json` even with
no body (deauth, delete, ...). With neither `ADMIN_TOKEN` nor
`DISABLE_ADMIN_TOKEN` set, `/admin` is not mounted at all
([L41–44](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/admin.rs#L41-L44)).

Admin routes kharon's operator tool uses (all under `/admin`):

| Route | Effect (from source) | Used for |
|---|---|---|
| `POST /invite {email}` ([L310](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/admin.rs#L310)) | 409 if the email exists. Creates a `User` with empty password hash. SMTP on: mails an invite token (org and member id `00000000-…`). SMTP off: stores an `Invitation` row instead. Ignores `SIGNUPS_ALLOWED` and `INVITATIONS_ALLOWED`. | tenant account creation |
| `GET /users/by-mail/<mail>` ([L400](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/admin.rs#L400)), `GET /users/<id>` ([L412](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/admin.rs#L412)), `GET /users` ([L357](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/admin.rs#L357)) | `User::to_json` plus `userEnabled`, `createdAt` (and `lastActive` on the list): `_status` (0 enabled, 1 invited), email, `organizations` (confirmed memberships), `key` and `privateKey` **ciphertext** ([user.rs L288–330](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/db/models/user.rs#L288-L330)) | lookup, reconcile |
| `POST /users/<id>/deauth` ([L474](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/admin.rs#L474)) | Logout push, deletes devices, resets the security stamp. **Does not touch the API key**, so a broker logs straight back in. | end sessions, not suspension |
| `POST /users/<id>/disable` ([L495](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/admin.rs#L495)), `/enable` ([L510](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/admin.rs#L510)) | `enabled = false` plus deauth. API-key login refuses a disabled user ([identity.rs L640](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/identity.rs#L640)). | suspension |
| `POST /users/<id>/delete` ([L421](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/admin.rs#L421)) | Fails "Can't delete last owner" while the user is the last confirmed Owner of any org. Otherwise deletes sends, emergency access, memberships, personal ciphers, folders, devices, 2FA, auth requests, the invitation, the user ([user.rs L365–390](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/db/models/user.rs#L365-L390)). | deletion, after the org |
| `POST /users/<id>/remove-2fa` ([L518](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/admin.rs#L518)) | Deletes the user's 2FA. | not used (the broker logs in by API key) |
| `POST /users/<id>/invite/resend` ([L528](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/admin.rs#L528)) | 400 if already registered. Re-mails with SMTP on; no-op with SMTP off. | not used with SMTP off |
| `POST /organizations/<org_id>/delete` ([L624](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/admin.rs#L624)) | Deletes the org's ciphers (attachment files too), collections, memberships, policies, groups, org API key, org row ([organization.rs L374–388](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/db/models/organization.rs#L374-L388), [attachment.rs L106–128](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/db/models/attachment.rs#L106-L128)). **Not** event rows. | deletion |
| `GET /organizations/overview` ([L604](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/admin.rs#L604)) | HTML only: per org user, cipher, collection, group, event and attachment counts and size. | reconcile (scraped, or skip) |
| `GET /diagnostics/config` ([L833](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/admin.rs#L833)) | `get_support_json()`: config with strings privacy-masked ([config.rs L418](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/config.rs#L418)). | preflight of the boolean settings |
| `POST /config/backup_db` ([L861](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/admin.rs#L861)) | SQLite only: `VACUUM INTO data/db_<UTC timestamp>.sqlite3` on the server; the file is not returned ([db/mod.rs L404–](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/db/mod.rs#L404)). | backup (see below) |

Admin routes the tool never calls, listed because a leaked token can:
`POST /config` and `/config/delete` (rewrite or drop the runtime config,
including `ADMIN_TOKEN`, `SIGNUPS_ALLOWED`, `SMTP_*`, `DOMAIN`), `POST
/users/org_type` (change a member's role in an org it is already in),
`POST /users/update_revision` (force every client to resync),
`DELETE /users/<id>/sso`, `POST /test/smtp`.

**There is no admin route that creates an organization or a collection, adds
a member, or reads or wraps any key.** That is structural, not an omission:

- `POST /api/organizations` ([organizations.rs L187](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/core/organizations.rs#L187))
  takes `key` (the new org key wrapped to the **creator's** RSA public key,
  EncString type 4), `keys` (org RSA public key plus private key encrypted
  under the org key), `collectionName` (EncString under the org key), `name`
  and `billingEmail` (both **plaintext**). It stores the caller as Owner,
  Confirmed, `access_all`, with `akey = key`, and creates the first collection
  in the same call. The guard is a logged-in user (`Headers`), gated by
  `ORG_CREATION_USERS` ([config.rs L1661](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/config.rs#L1661)).
- `POST /api/organizations/<org_id>/collections` ([L470](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/core/organizations.rs#L470))
  takes `name` as an opaque string (the client sends an EncString under the
  org key) and needs a Manager-or-above member.
- Only a client holding the user key can produce `key`; the server and the
  admin never see the org key in usable form.

So every key-bearing step is **[CL]**, and the admin token is limited to user
lifecycle, org deletion and instance config.

## Instance configuration (shared instance)

Set once by **[OP]** in the instance's environment, not through `/admin`
(env is the floor; `POST /admin/config` writes `config.json`, which overrides
env, so preflight re-reads the effective values):

| Setting | Value | Why (source) |
|---|---|---|
| `SIGNUPS_ALLOWED` | `false` | Admin invites still work ([config.rs L636–637](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/config.rs#L636)). |
| `SIGNUPS_DOMAINS_WHITELIST` | empty | A non-empty whitelist **overrides** `SIGNUPS_ALLOWED` ([L1630–1636](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/config.rs#L1630)). |
| `INVITATIONS_ALLOWED` | `false` | Otherwise any org owner, i.e. any tenant, can invite an unknown email and so create accounts ([organizations.rs L1037–1052](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/core/organizations.rs#L1037)). It is checked only for emails with no account. |
| `ADMIN_TOKEN` | Argon2id PHC | Plain text is accepted but warned about ([config.rs L1349–](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/config.rs#L1349)). |
| `DISABLE_ADMIN_TOKEN` | `false` | `true` turns the guard off entirely. |
| SMTP | **off** (proposed; open question 1) | See [the SMTP choice](#the-smtp-choice). |
| `EMERGENCY_ACCESS_ALLOWED` | `false` | `register` admits an emergency-access grantee even with signups off ([accounts.rs L369–372](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/core/accounts.rs#L369)). Whether a tenant can trigger that with SMTP off is **unverified**; off costs nothing. |
| `PASSWORD_HINTS_ALLOWED` | `false` | No hint for a generated password. |
| `ORG_CREATION_USERS` | empty (= all), proposed; open question 3 | Every account is a tenant; a second org only locks that tenant's own broker (REQ-CRY-008). |
| `ORG_EVENTS_ENABLED` | `false` (default) | Less per-action metadata (with IPs) on the operator side. |
| `/admin` at the reverse proxy | operator network only | Vaultwarden has no IP control on `/admin` (above), so the proxy is the only network gate. |

### The SMTP choice

Registration differs by SMTP, from source:

- **SMTP off.** `POST /admin/invite` stores an `Invitation` row.
  `POST /identity/accounts/register/send-verification-email` then returns a
  30-minute registration JWT **in the response** to anyone who names that
  email ([identity.rs L1058–1104](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/identity.rs#L1058),
  [auth.rs L476](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/auth.rs#L476)),
  and `register/finish` takes the invitation. The `Invitation` row has no
  expiry of its own. So **knowing the address is the whole credential until
  the tenant registers.** Also with SMTP off, an owner inviting an
  **existing** user is auto-Accepted with no consent step
  ([organizations.rs L1060–1066](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/core/organizations.rs#L1060)).
- **SMTP on.** No `Invitation` row; the invite token goes to the mailbox, and
  registration must present it (`orgInviteToken`, `organizationUserId =
  00000000-0000-0000-0000-000000000000`)
  ([accounts.rs L314–327, L357–365](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/core/accounts.rs#L314)).
  Org invites need the invitee to accept. The exact link format the client
  parses the token from is **unverified** (it is in the mail templates, not
  read).

Proposal: **SMTP off**, with these mitigations, because it keeps provisioning
mailbox-free and the customer's real email off the instance:

1. The tenant address is `k-<26 base32 chars, ≥ 128 bits>@<tenant mail
   domain>` on an operator domain. It is handed to the customer out of band,
   like the API key today, and is not otherwise published.
2. The **[CL]** registration runs right after the invite, and the operator
   tool's **invite-expiry job** (step 9) deletes any invited-but-unregistered
   user after a bound (proposed 24 h; `POST /admin/users/<id>/delete` also
   deletes the `Invitation`). This is the only automatic delete in the
   design; reconcile (step 8) never deletes.
3. A registration that fails ("Registration not allowed or user already
   exists") aborts provisioning before any login. The client never uses an
   account it did not just register.
4. Reconcile (step 8) catches a squatted address and any foreign membership.

What the cross-tenant auto-accept costs, given the address: tenant A invites
B's account into org A, it is auto-Accepted, A confirms it with B's public
key (`GET /api/users/<id>/public-key` is open to any logged-in user,
[accounts.rs L565](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/core/accounts.rs#L565)),
and B's sync profile lists org A (`organizations` = confirmed memberships,
[user.rs L290](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/db/models/user.rs#L290)).
B's broker then locks with `scope_widened`. **That is availability only.** A
learns nothing of B's, because B never wraps a key to A. The lock itself is
implemented and E2E-tested: REQ-CRY-008's check reruns on every sync, and a
second org appearing while unlocked locks with audit `scope_widened`. What is
**unverified** is only that Vaultwarden's owner-invite auto-accept produces that
profile on a live instance (reasoned from the profile shape, not run). The `SingleOrg` policy does not prevent it: it
exempts Owners and Admins and checks only memberships typed below Admin
([org_policy.rs L321–352](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/db/models/org_policy.rs#L321)).
Recovery: **[CL]** `POST /api/organizations/<org A>/leave` as B
([L241](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/core/organizations.rs#L241)),
or **[OP]** deletes org A after review. There is no admin route that removes
a single membership.

## Provisioning sequence

Shared instance, SMTP off. Steps 1–6 and 9 are new. After step 8 the managed
runbook continues from §4 (ntfy) on.

0. **[OP] Preflight.** Log in to `/admin`. Read `GET /admin/diagnostics/config`
   and refuse to provision unless the booleans in the table above hold
   (`signups_allowed`, `invitations_allowed`, `disable_admin_token`,
   `emergency_access_allowed`, `password_hints_allowed`, `mail_enabled`
   (expected `false` under the SMTP-off proposal, open question 1), and a
   whitelist that is empty). That the masked support JSON carries those fields
   unmasked is **unverified** (`privacy_mask` applies to strings; the field
   list was not read). Refuse a plain-text admin token by its shape, on the
   operator side.
1. **[OP] Invite.** Mint the tenant address. `GET /admin/users/by-mail/<addr>`
   must answer 404. `POST /admin/invite {email}` returns the user JSON; record
   `tenant id ↔ user id ↔ address ↔ invited_at` in the operator ledger (a
   file on the operator host; no secret in it). Hand the address to the
   customer.
2. **[CL] Keys, in memory.** `kharon init` generates the 160-bit password and
   prints it once (REQ-DEP-007, unchanged). In the same process, with the
   lowercased address as salt:
   - master key with Argon2id at kharon's defaults (m = 64 MiB, t = 3, p = 4;
     §3.1), stretched key via HKDF, auth hash = PBKDF2-HMAC-SHA256 with the master key as the
     password input, the master password as the salt, 1 iteration (Bitwarden's
     order);
   - user key: 64 random bytes, wrapped under the stretched key (type 2);
   - RSA-2048 keypair; private key as PKCS#8, type 2 under the user key;
     public key as SPKI DER, base64.
3. **[CL] Register.** `POST /identity/accounts/register/send-verification-email
   {email}` with `Accept: application/json` returns the token. Then
   `POST /identity/accounts/register/finish` with `email`,
   `emailVerificationToken`, `masterPasswordAuthentication {kdf, salt,
   masterPasswordAuthenticationHash}`, `masterPasswordUnlock {kdf, salt,
   masterKeyWrappedUserKey}` and `userAsymmetricKeys {publicKey,
   encryptedPrivateKey}` ([accounts.rs L104–262](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/core/accounts.rs#L104)).
   Both `salt`s must equal the lowercased email and the two `kdf`s must match,
   or the server answers 422 (`unprocessable`, L141). The token's `sub` is
   compared **case-sensitively** with `email` (L290–293), so send the
   lowercased address in both calls. On "already exists" → stop (mitigation 3).
4. **[CL] Log in.** `grant_type=password` with the auth hash and device fields,
   for a user access token. No 2FA exists yet, and SMTP off sends no
   new-device mail.
5. **[CL] Organization and collection.** Generate the org key (64 bytes) and
   an org RSA-2048 keypair. `POST /api/organizations` with
   `key = RSA-OAEP-SHA1(own public key from step 2, org key)` (type 4),
   `keys`, `collectionName = Enc(org key, "kharon")`, `name = "kharon"`,
   `billingEmail = <tenant address>`, `planType = 0` (ignored). The org key is
   wrapped **only to the public key this process generated in step 2**, never
   to one fetched from the server: that is the property that keeps a
   malicious server from getting an org key wrapped to its own key. More
   collections, if asked for: `POST /api/organizations/<org>/collections`.
6. **[CL] API key and handover.** `POST /api/accounts/api-key
   {masterPasswordHash}` ([L1520](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/core/accounts.rs#L1520))
   returns `apiKey`; `client_id = "user." + <user id>`. Write the API-key JSON
   at `0600` for `kharon setup --api-key-json`. Then sync and run the same
   checks setup and doctor already run (one org, the org key unwraps, the
   collection name decrypts). The process zeroizes and exits; the password
   exists only on the terminal it printed to.
7. **[HU] Logins.** The customer signs in to the web vault as the tenant
   account and adds or moves the logins into `kharon`, as on the existing
   Vaultwarden path.
8. **[OP] Reconcile.** `GET /admin/users/by-mail/<addr>`: `_status = 0`,
   `userEnabled`, exactly one entry in `organizations`. Over `GET /admin/users`:
   every user is in the ledger, and every tenant has one confirmed org. Run on
   a timer, not only at provisioning. Any mismatch is a page to the operator
   (`unknown_user`, `tenant_foreign_org`, `invite_stale`), never an automatic
   delete. `invite_stale` means an invite the expiry job (step 9) should have
   removed and did not: still unregistered one timer period past the bound.
9. **[OP] Invite expiry.** A separate job on the same timer, run before
   reconcile. It deletes a user only when all three hold: the ledger records
   the user as invited and not yet registered, `invited_at` is older than the
   bound (24 h), and the instance shows the account never completed
   registration (which admin field shows this is **unverified**; the builder
   pins it from source). It never deletes a user missing from the ledger
   (that is `unknown_user`, paged by reconcile) or one that registered. Each
   delete closes the ledger entry and is logged as `invite_expired`.

Then the managed runbook from [§4 (ntfy)](managed-deploy-runbook.md#4-ntfy)
(setup takes the API-key file and the address; the IDs are discovered).
Steps 2–6 are one CLI subcommand; the name (`kharon provision`, or a flag on
`setup`) is the builder's call. It runs where `kharon init` runs, because the
master password exists there. On a managed deploy that is the customer's
machine (runbook §3), so the operator never sees the password.

**This needs encrypt-direction crypto kharon does not have yet**: RSA-2048
keygen, OAEP encrypt, EncString type 2 encrypt, user and org key generation.
`kharon-bwcrypto` decrypts only (REQ-CRY-002/004). Proposal: put it in a
separate crate used only by the CLI, so the kharond binary keeps no encrypt
or keygen path. RUSTSEC-2023-0071 (Marvin) concerns private-key timing; OAEP
encryption is a public-key op and keygen is local, so neither is exposed to
the server. That reasoning is mine, not an advisory statement.
Test vectors: register with this code against a Vaultwarden fixture, then
unlock with `bw` and with kharond, both decrypting a known item.

## Where the admin token lives

**Operator side only, never on a broker.**

- **At rest, server side:** `ADMIN_TOKEN` as an Argon2id PHC in the
  instance's environment. The server holds no usable token.
- **At rest, operator side:** the plaintext token lives in the operator's own
  vault (Lothrop's pattern: `rbw` on his machine), read into the operator
  tool's memory per run. It is never in a file on a broker, in kharon config,
  in a handoff doc, in argv, or in a log.
- **In use:** the tool trades it for a `VW_ADMIN` cookie (20 min) and holds
  only that afterwards.

Enforcement, each with a test in the implementation PR:

1. **Network.** The reverse proxy serves `/admin` only to the operator
   network (tailnet ACL or Access with an operator identity). From a broker
   host `/admin` is refused at the proxy. This is the control that matters,
   because Vaultwarden checks nothing but the cookie.
2. **Packaging.** The operator tool is its own crate and binary, not a
   dependency of kharond and not in the broker image (a `cargo tree` check
   in CI).
3. **Config.** kharond has no admin-token key. Whether the config parser
   already rejects unknown keys is **unverified** here; if not, the
   implementation adds a named refusal for `admin_token`-shaped keys.
4. **Canary.** The provisioning E2E uses a canary admin token and greps the
   broker's logs, config dir and image for it: 0 hits.

## Per-org backup and deletion

**Vaultwarden has no per-org backup.** It is one database (SQLite by default
at `data/db.sqlite3`; MySQL or PostgreSQL optionally) plus a data dir with
`attachments/`, `sends/`, `icon_cache/`, `tmp/` and the JWT signing key
`rsa_key` by default
([config.rs L519–535](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/config.rs#L519)).
`backup_db` snapshots the whole SQLite DB only, without attachments or sends.
Where `config.json` lands was not read: **unverified**.

What one tenant's rows in a backup hold:

| Data | Form |
|---|---|
| Item fields, collection names, attachment contents | EncString / encrypted files: ciphertext |
| Org row | `name`, `billing_email` **plaintext**; org private key encrypted under the org key |
| Membership | `akey`: the org key wrapped to the tenant's RSA key |
| User row | email **plaintext**; KDF params; server-side hash of the auth hash; user key under the master key; RSA private key under the user key; **the personal API key, stored as generated** ([accounts.rs L1508–1510](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/core/accounts.rs#L1508)); security stamp; devices; `created_at` and activity times |
| Events | only if org events are enabled |

So a backup decrypts nothing without a master password, and with a 160-bit
password the offline attack is out of reach (REQ-DEP-007). But it **does** hold
every tenant's API key, and with the tenant account being its org's Owner, an
API key logs in with full rights on that org: delete, move or corrupt items
(kharond fails closed on a bad MAC, REQ-CRY-003). **A leaked backup is
therefore an integrity hit to every tenant.** Backups are encrypted at rest to
an operator key and kept off the instance host.

Proposed shape:

- **Backup unit = the instance.** A snapshot of the DB plus `attachments/`,
  encrypted, on a schedule, with retention R (open question 4).
- **Per-org restore = a procedure, not a feature.** Restore the snapshot into
  a scratch instance, then copy that tenant's rows (user, org, membership,
  collections, collection links, ciphers, attachments) into the live
  instance. The exact table set has to be read from the migrations at
  implementation time: **unverified**. Acceptance is a restored tenant's
  broker unlocking and listing the same items, with no other tenant's rows
  touched.
- **Customer-side export** stays available: `GET
  /api/organizations/<org>/export` (org admin auth, ciphertext,
  [L3123](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/core/organizations.rs#L3123))
  or the web vault's encrypted export. Not part of provisioning.

Deletion of a tenant, all **[OP]**, idempotent, in this order (the order is
forced by the last-owner check):

1. `POST /admin/users/<id>/disable`: the broker can no longer log in.
2. `POST /admin/organizations/<org_id>/delete`: items, attachment files,
   collections, memberships, policies, org API key.
3. `POST /admin/users/<id>/delete`.
4. `GET /admin/users/by-mail/<addr>` → 404; ledger entry closed.
5. The tenant's ciphertext stays in snapshots until R expires. State R in the
   customer terms. Event rows, if org events are on, stay until
   `EVENTS_DAYS_RETAIN` purges them.

## Dedicated instance option

Same tool and sequence, pointed at a per-customer instance (its own host or
container, DB, hostname, admin token and backups). It buys:

- availability and integrity isolation: another tenant, a shared-instance bug
  or the shared admin token no longer reach this customer;
- no cross-tenant invite vector, and no other tenant's metadata beside theirs;
- a free choice of SMTP and version pinning.

It does **not** hide metadata from the operator, who runs that instance too.
Cost per instance (memory, upgrades, a backup set each) is real but
**unmeasured** here. When to offer it, and the price, is Lothrop's call (open
question 6).

## Refusals

- **Bitwarden cloud tenant accounts.** Out of scope: Bitwarden's terms bar
  accounts registered by automated methods, and more than one free account
  per person or entity. Cloud also requires an emailed verification before
  the account exists, and SCIM only invites. See Muse's verified check on #401.
  Cloud customers keep the guided path.
- **The admin token on a broker**, in kharon config, or in any artifact a
  broker can read.
- **kharond calling `/admin` or any write route.** N3 stays: kharond is
  read-only. The CLI's writes in steps 3–6 create an account, an org and a
  collection, never a vault item.
- **One broker account shared across tenants** (blast radius, Muse on #401).
- **Wrapping an org key to any public key the client did not generate in the
  same run** (step 5). No confirm step exists in this design.
- **Minting an org API key.** The Public API's `POST
  /public/organization/import` creates users without checking
  `INVITATIONS_ALLOWED` ([public.rs L53–97](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/core/public.rs#L53)).
  Read in source, not run. kharon never creates one. A tenant could, which is
  one more reason reconcile looks for unknown users.
- **`DISABLE_ADMIN_TOKEN = true`** and a plain-text `ADMIN_TOKEN` on the
  shared instance.

## Risks and accepted trade-offs

Accepted (Lothrop, 2026-12-04):

- **A leaked admin token, or a Vaultwarden bug, reaches every tenant, for
  availability and integrity only, never decryption.** With the token:
  disable or delete any user, delete any org, end sessions, invite arbitrary
  addresses (a signup bypass), rewrite the config (re-enable signups, point
  SMTP elsewhere, replace `ADMIN_TOKEN` and lock the operator out). It reads
  every tenant's email, wrapped user key and wrapped private key, which is
  offline-attack material only, and infeasible against 160-bit passwords. It
  has no route to an org key or plaintext. With the token, the cross-tenant
  invite vector above no longer needs a guessed address, since
  `GET /admin/users` lists them all: still availability only.
- **The operator sees metadata**: each tenant's address, created and
  last-active times, item, collection and attachment counts and sizes per org,
  the org name, and at the proxy each broker's and customer's IP and sync
  rhythm (REQ-CRY-009 syncs at least every 5 min while unlocked). Fills do not
  touch Vaultwarden.

Not covered by "never decryption", stated so nobody over-reads it:

- **[HOST] serves the web vault.** Whoever controls the instance host can
  ship modified web-vault JS and capture the master password the next time
  the customer signs in to add logins (step 7). That is the SPEC's existing
  Operator row ("trusted exactly as the broker host is"), not a new power,
  but on a shared instance one host compromise reaches every customer who
  signs in. A customer who wants to avoid it adds logins from a native client
  or the `bw` CLI instead. Whether that is worth documenting as a
  recommendation is open question 7.
- **Squatting the invite window** (SMTP off): availability only, by
  mitigation 3.
- **Web-vault crypto upgrades.** The customer signs in to the web vault as
  the tenant account. If a current web vault migrates that account to
  "account cryptography v2" (EncString type 7, COSE keys), kharond refuses
  the account (fail closed, OQ-8). Vaultwarden 1.37.5 with its bundled
  web vault did not do that migration on a first sign-in in the #440
  live run (2026-12-13): the account's keys stayed EncString type 2 and
  kharond unlocked afterwards. A later web vault may differ, so check it
  again when the pinned Vaultwarden version changes.
- **API keys in the clear in the DB** (above): integrity across tenants on a
  DB or backup leak.

## Open questions for Lothrop

1. **SMTP off or on** for the shared instance. Off (proposed): mailbox-free,
   random operator-domain addresses, and an address that is a credential
   until registration. On: the customer's own address, an invite mail round
   trip in provisioning, and no auto-accept.
2. **Who runs steps 2–6.** The customer's machine (proposed, matching runbook
   §3: the operator never sees the password), or operator-run for a
   zero-touch signup (the operator sees it, as SPEC's Operator row already
   allows).
3. **`ORG_CREATION_USERS`**: all (proposed) or a per-tenant allow-list edited
   through `/admin/config` around each provisioning (config churn, and it
   races).
4. **Backup retention R** and whether per-tenant restore is promised to
   customers or is best effort.
5. **Where the production shared instance runs** and how its `/admin` is
   gated (tailnet ACL or Access). The #440 live run's instance is settled on
   record (#440 and the Groom's assumption 2: kharon-407, stood up for the run).
6. **Dedicated instance**: on request only, or a paid tier.
7. **Web-vault exposure**: recommend that customers add logins from a native
   client or `bw`, or accept the web vault as is.

## Proposed SPEC rows

Proposals for the implementation PR only. SPEC.md is not edited here. IDs
assume a new area `PRV`, added to the area list in SPEC's header.

- **N5 note**: "Multi-tenancy, where offered, lives in a service-hosted
  Vaultwarden and the operator tooling (§9), never in kharond: one broker,
  one account, one org (REQ-CRY-008)."
- **N3 note**: the provisioning CLI creates an account, an org and
  collections, never items. kharond stays read-only.
- **§2.1 actor row**: "Vaultwarden admin (operator tooling with the admin
  token)", with the capabilities in [Risks](#risks-and-accepted-trade-offs).

| ID | Requirement | AC (sketch) |
|---|---|---|
| REQ-PRV-001 | The admin token is held only by operator tooling. No broker artifact contains it, and `/admin` is unreachable from broker hosts. | `cargo tree -p kharond` excludes the operator crate. The provisioning E2E with a canary token finds 0 hits in broker logs, config and image. A broker-host request to `/admin` is refused at the proxy; an operator-network request gets the login page. |
| REQ-PRV-002 | The operator tool refuses to provision against an instance whose effective config allows signups, has a domain whitelist, allows invitations, disables the admin token, allows emergency access, allows password hints, or has mail enabled while SMTP-off is the chosen mode. | Table of bad configs, each refused with a named error. |
| REQ-PRV-003 | The tenant address has ≥ 128 bits of randomness. An invite unregistered after 24 h is deleted by the invite-expiry job (step 9), the only automatic delete. | Address generator test. A fixture invite older than the bound is removed by the expiry job, and the `Invitation` is gone. A registered user and a user missing from the ledger, both older than the bound, are not deleted. |
| REQ-PRV-004 | The CLI registers the account, creates the org with its key wrapped only to the public key generated in the same run, mints the personal API key, and never sends or stores the master password or master key. | E2E against a Vaultwarden fixture, then `kharon doctor` passes. A capture of the CLI's requests holds the auth hash, never the password or master key. `bw` and kharond decrypt a known item. A test proves step 5 never calls `GET /users/<id>/public-key`. |
| REQ-PRV-005 | A failed registration aborts before any login. | Squatted-address fixture → `tenant_address_taken`, and 0 later requests. |
| REQ-PRV-006 | Reconcile flags unknown users, tenants with other than one confirmed org, and stale invites (ones the expiry job of REQ-PRV-003 missed), without deleting. | Fixtures for each → `unknown_user`, `tenant_foreign_org`, `invite_stale`. The user count is unchanged after reconcile; only the expiry job deletes. |
| REQ-PRV-007 | Tenant deletion runs disable → org delete → user delete → 404 check, and is idempotent. | E2E: a second run is a no-op. The broker's next login is refused after step 1. |
| REQ-PRV-008 | Instance backups are encrypted to an operator key, and per-tenant restore is tested. | Restore one tenant from a snapshot into a live fixture: its broker unlocks with the same `list`, and another tenant's rows are byte-identical before and after. |
| REQ-PRV-009 | The CLI's encrypt and keygen code is not linked into kharond. | `cargo tree -p kharond` excludes the crate. A symbol check on the kharond binary finds no RSA keygen. |

The docs half (an operator runbook section, and first-run's Vaultwarden row
pointing here) ships with the implementation.
