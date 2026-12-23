# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed (breaking — protocol strictness)
- **DID resolution checks the document `id`.** `DID.resolve/2`, `PLC.resolve/2` and `Web.resolve/2` answer `{:error, :did_mismatch}` when the served document is for another DID (new `Document.parse/2`).
- **Resolution refuses non-atproto DIDs** before fetching (`{:error, :invalid_did_format}`). New `DID.atproto_valid?/1`: `did:plc:` + 24 chars of `[a-z2-7]`, or `did:web:` + a lowercase hostname with no path and no port except on loopback (`localhost%3A<port>`, `127.0.0.1%3A<port>`) (new `Web.valid_host?/1`). `DID.valid?/1` stays the generic syntax check (lexicon `did` format). `did:web:example.com:user` no longer becomes `https://example.com:user/`.
- **PLC tombstones**: a 410 from the directory is `{:error, :tombstoned}` (was `{:http_error, 410}`) in `PLC.resolve/2` and `get_data/2`.
- **Handle resolution**: the DID from DNS or HTTPS must be `DID.atproto_valid?/1`; several `did=` TXT records naming different DIDs fail (`:multiple_dids`); multi-chunk TXT records are joined. New `Handle.parse_txt_records/1`.
- **Handle aliases are case-insensitive**: `Document.get_handle/1` returns the first syntactically valid handle alias, lowercased; new `Document.claims_handle?/2`.
- **Data model**: `DataModel.validate/1` rejects integers outside int64 (`:integer_out_of_range`), empty map keys (`:empty_map_key`) and nesting deeper than 32 (`:max_depth_exceeded`). `CBOR.encode/1` returns `{:error, :integer_out_of_range}` instead of emitting a bignum. Unknown `$` keys stay ignored, as the spec asks.
- **Space repo bytes**: `Spaces.Repo.read/1` / `verify/4` keep byte strings as `%CBOR.Tag{tag: :bytes}` (new `CBOR.decode_links/1`), so an exported record re-encodes to the same CID.
- **Lexicon validator**: a union variant from another lexicon is checked in that lexicon's context (local `#refs` inside it resolve correctly); blob `accept` supports `type/*` and `*/*`; blob `maxSize` is enforced.

### Changed (breaking — space URIs follow proposal 0016's published beta)
Only the addressing is the beta's. Everything else about Spaces is still the November 12 alpha described below. It is checked against Exosphere's own vectors, not against a second implementation that speaks the beta form.
- **A space is `at:space/{did}/{type}/{skey}`** (was `at://{did}/space/{type}/{skey}`), and a record in one is `at:space/{did}/{type}/{skey}/{author}/{collection}/{rkey}`. `AtUri.parse/1`, `make_space/3`, `make_space/6` and `to_string/1` use it. Public record URIs do not change. `parse/1` refuses the alpha form rather than reading it as a public record.
- **New `AtUri.parse_legacy_space/1`** reads the alpha form, for converting stored values offline. Do not use it on anything received from a peer. See "Migrating alpha space references" in `docs/spaces.md`.
- **Every Spaces call checks the reference it is given.** Requests answer `{:error, :invalid_space_ref}` without contacting the host. Encoders (`Commit.build/2`, `Repo.serialize/2`, `SpaceMeta.encode/1`, `Mac.commit_headers/2`, `Mac.record_headers/3`) raise `ArgumentError`. `SpaceMeta.decode/1` answers `:invalid_space_meta`, and `Credential.decode_revocation/1` `:invalid_revocation`.
- **Delegation tokens and credentials must name the beta form in `sub`** (`{:error, :bad_subject}`). `Credential.get_delegation_token/3` and `authorize_space_sync/4` now read the delegation token and refuse one for another space, so an opaque string no longer passes as a token, in a test double for instance.

### Changed (breaking — follows the Spaces November 12 alpha at atproto `d4def6e`, `permissioned-data`; the public beta surface)
The lexicons, PDS behaviour and `@atproto/space` followed are bluesky-social/atproto branch `permissioned-data` at `d4def6e` (`0.0.0-spaces-alpha-20261112204144`). This section supersedes the `4037310` entries below where they overlap. The November 5 wire formats are not kept: the proposal says the old and new MAC and secret formats must not both be supported, and November 5 peers are not supported at all.
- **The KEM secret is an HPKE export** (section 6a). New `Exosphere.ATProto.Crypto.HPKE` (RFC 9180 base mode, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, Export-only AEAD: `send_export_base/5`, `receive_export_base/5`, `encap/2`, `decap/2`, `key_schedule_base/2`, `export/3`) and `Crypto.hkdf_extract_sha256/2` / `hkdf_expand_sha256/3`. `Spaces.Kem.encapsulate/2` / `decapsulate/2` keep their shapes but derive the export with `info` `"atproto-mac"`, which differs from the November 5 secret for the same keys. `Kem.derive_shared_secret/3` and `hkdf_sha256/4` are removed.
- **MACs are RFC 9421 `hmac-sha256` HTTP Message Signatures** (sections 6b–6e). A syncer asks with `Accept-Signature: mac=("atproto-space-commit";sf);keyid="did:key:…";tag="atproto-space-commit"` (or the `atproto-space-record` profile) and the host answers with a signed `Atproto-Space-Commit` / `Atproto-Space-Record` header plus `Signature-Input` / `Signature`. `Spaces.Mac` is rewritten: `format_request/2`, `request_headers/2`, `verify_commit/3`, `verify_record/4` (syncer); `parse_request/2`, `decapsulate/2`, `commit_headers/2`, `record_headers/3`, `exposed_headers/1` (host); `tag/1`, `covered_header/1`. Removed: `commit_mac/2`, `commit_context/3`, `record_mac/3`, `want_mac_header/2`, `want_mac_header_name/0`, `mac_header/2`, `mac_header_name/0`, `parse_want_mac_header/2`, `parse_mac_header/2`. Every MAC failure is `{:error, {:invalid_space_mac, reason}}`; the bare `{:error, :invalid_mac}` is gone (now reason `:mac_mismatch`).
- **`Commit.mac/2` is `Commit.mac_headers/2`** (the host's response headers, from a decapsulated MAC request), and **`Commit.verify/4` and `Repo.verify/4` take the request's `Kem.encapsulation()` and the response headers** in place of `shared_secret, mac`. Both check that the covered `Atproto-Space-Commit` header matches the commit field for field (`{:invalid_space_mac, :commit_mismatch}`).
- **Credential signatures are found by tag** (section 5). `HttpSignature.headers/3` signs under the label `sig`; `verify/2` finds exactly one `tag="atproto-space-credential"` signature under any label, checking `keyid` and `alg` only when present. `{:missing_header, "signature-input" | "signature"}` and `:wrong_signature_tag` are replaced by `:missing_http_signature`, plus the new `:multiple_http_signatures`. `signature_base/2` is `signature_base/3`; new `find_signature/3`, `members_with_tag/2`, `format_components/1`, `normalize_headers/1`.
- **`Credential.mint/4` is `Credential.authorize_space_sync/4`** (`getSpaceCredential` → `authorizeSpaceSync`). New `notify: [endpoint:, token:]` option registers for notifications (`{:error, :invalid_notify}` if the endpoint is not an http(s) URL or the token exceeds 512 bytes); the result gains `space_rev:` (a TID, or `nil` before the space's first update). New refusals: `:not_authorized`, `:registration_not_confirmed`, `:upstream_failure` (retry; the registration is kept). Host side: `decode_authorization_request/1`, `authorization_response/2`.
- **Notification registration moves into `authorizeSpaceSync`** (section 4). `Sync.register_notify/5`, `Sync.unregister_notify/5`, `Sync.decode_notify_space_status/1` are removed (to unregister, stop reauthorizing and reject the `registrationExpired` notice with a 400). New in `Spaces.Sync`, for a syncer: `decode_confirm_registration/1`, `confirm_registration_response/1`, `decode_space_update/1` (updates matched on the full `$type`: `%{type: :repo_write | :repo_removed | :space_deleted | :registration_expired | :unknown}`), `token_matches?/2`. For a space host: `confirm_registration/4` (`{:error, :registration_not_confirmed}`), `notify_space_update/5`, `encode_space_update/3`.
- **`notifyRepoUpdate` is sent by repo hosts to the space host only**, with `{space, repo, repoRev, data}` and service auth (`lxm=com.atproto.space.notifyRepoUpdate`). New `Sync.notify_repo_update/4` (service auth defaulting `iss` to the repo, `aud` to `{authority}#atproto_pds`) and `Sync.check_repo_update_auth/2`. `Sync.decode_notify_repo_update/1` now returns `%{space:, repo:, repo_rev:, data:}` (no `space_rev:` / `prev_space_rev:`) and `{:error, :invalid_request}` for any malformed body (was `{:missing_field, name}`).
- **The writer set has a lifecycle** (section 7). `Sync.list_writers/4` entries are `%{type: :repo_write, repo:, repo_rev:, data:, space_rev:}` or `%{type: :repo_removed, repo:, space_rev:}`, read from `com.atproto.space.defs#repoWrite` / `#repoRemoved`; unknown union members are skipped, untyped or malformed entries are `{:error, :invalid_writer}`. Host side: `Sync.encode_writer/1`, `Sync.list_writers_output/1`.
- **`listRepoOps` carries a MAC'd commit on every page.** `Sync.list_repo_ops/5` returns `commit:` on every page (a page without one is `{:error, :missing_commit}`) and verifies each page's MAC. New `Sync.sync_repo/6` pages from a known `%{rev:, lthash:}` until there is no cursor, checks op order and inlined values, and compares the result with the last page's commit (`{:error, {:diverged, commit}}`, `:ops_out_of_order`, `{:record_cid_mismatch, path}`, `:repeated_cursor`). `RepoNotFound` (a never-written or collected repo; treat it as empty) is `{:error, :repo_not_found}`.
- **Every MAC'd request derives a fresh HPKE secret**, retries and pages included. `kem_key:` may now be a resolver `fn refresh? -> {:ok, key} end`: on a failed verification the client re-resolves the key and retries once, as the proposal advises. `Sync.get_repo/5` refuses a response whose content type is not `application/vnd.dasl.star` (`{:error, {:unexpected_content_type, ct}}`); every sync read forwards `:timeout` / `:follow_redirects`.
- **Policies** (section 2): `managingApp` must be a `did#serviceId` with a `did:plc` or atproto `did:web` DID — no path component, no port except on localhost (`Policy.managed/2` raises, `decode/1` answers `{:error, :invalid_managing_app}`), `allowedApps` must be URIs (`:invalid_allowed_apps`); new `Policy.validate/1`, checked by `Space.create_space/5` / `update_space/5` before sending. `Managedspace.check_access/4` defaults to a 10s timeout; new `Managedspace.lxm/0`, `decode_check_access/1`, `check_access_response/2`; `Memberspace.member/3`, `decode_put_members/1`, `decode_remove_members/1`.
- **Commits are shape-checked like `defs#commit`**: `Commit.well_formed?/1` (behind `Commit.verify/4`, `Repo.read/1` / `verify/4`, and so every sync read) now requires `rev` to be a TID, `repo` a DID and `space` a space-ref; anything else is `{:error, :invalid_commit}`.
- **`Credential.verify_request/2` combines repeated `Signature-Input` / `Signature` field lines** before finding the credential signature (as `HttpSignature.verify/2` does), so a signature on a second field line verifies and two credential-tagged signatures are `{:error, :multiple_http_signatures}`. It also accepts Req-style maps of list values.
- **Structured-field Decimals serialize fixed-point** (RFC 9651 §4.1.5: up to 12 integer digits, 1–3 fractional digits rounded half-even); a Decimal parameter such as `x=1500.0` no longer re-serializes as `1.5e3` into a signature base.
- **Space meta archives**: `SpaceMeta.encode/1` leaves writers with `removed_at` out; `decode/1` rejects any writer carrying `rev`. New `Space.star_content_type/0`.
- **Conformance**: the counterparty corpus predates this release; its November 5 KEM secrets and MACs are no longer asserted until it is regenerated (see `test/fixtures/spaces-corpora/SOURCE.md`), and the November 12 bytes are pinned by the reference's own vectors and the second encoder, rewritten for the HPKE export and the RFC 9421 base. The `:external` spec pins follow `permissioned-data` at `d4def6e` and check the space namespaces' complete method set.

### Changed (breaking — follows the Spaces alpha at atproto `4037310`, `atproto-spaces-cleanup`, 2026-11-05)
The lexicons and PDS behaviour followed are bluesky-social/atproto branch `atproto-spaces-cleanup` at `4037310`, which carries branch `atproto-spaces-lexicon-review` up to `7089c42`; the STAR container stays at `permissioned-data` `98ef3a6` (the cleanup branch forked at `99bf6e2`, before `@atproto/star` and its control byte). This section supersedes the `98ef3a6` entries below where they overlap; old names are not kept as aliases.
- **`Sync.list_repos/4` is `Sync.list_writers/4`** (`listRepos` → `listWriters`), and its entries are `%{repo:, repo_rev:, space_rev:, data:}` — the wire field `did` is now `repo`, and a pre-rename `did` is not read across.
- **Notifications renamed.** `Sync.decode_notify_write/1` is `decode_notify_repo_update/1` (`notifyWrite` → `notifyRepoUpdate`, same body). `notifySpaceDeleted` is replaced by `notifySpaceStatus{space, status}`; new `Sync.decode_notify_space_status/1` decodes `status: "deleted"` to `:deleted`. `Credential.notify_credential_revoked/5` is `notify_credentials_revoked/5` (`notifyCredentialRevoked` → `notifyCredentialsRevoked`).
- **`Sync.unregister_notify/5` takes service auth, not a credential** (`bf4b6ff`): its fourth argument is `[service_auth: [key: service_signing_jwk]]` (`iss` the service's bare DID, `aud` `{authority}#atproto_pds`, `lxm` the method, all defaulted) or pre-minted `headers:`. `Sync.register_notify/5` now requires a `did#serviceId` reference (`{:error, :invalid_service}` for a bare DID, which the host refuses).
- **`getSpaceCredential` sends `credentialKey`** (was `credentialKid`); `Credential.mint/4`'s arguments are unchanged.
- **Batch member-list changes.** `Memberspace.put_member/5` / `remove_member/5` are `put_members/5` / `remove_members/5` (`putMembers` / `removeMembers`, 1–100 entries in one commit; entries are `com.atproto.memberspace.defs#member`). An empty, oversized or malformed batch is `{:error, :invalid_members}`.
- **`Managedspace.check_user_access/6` is `check_access/4`** (`checkUserAccess{user, access}` → `checkAccess{repo}`), returning `{:ok, %{read:, write:}}`; `repo:` is optional (an anonymous read) and `client_id:` passes an attested client.
- **Admin field renames**: `createSpace` and `getSpace` answer `space` (was `uri`); `listSpaces` filters by `spaceDid` (`Space.list_spaces/3` option `:space_did`, was `:did`) and its views carry `space` plus the account's `repoRev`, `spaceRev` and `data`; `removeWriter` takes `repo` (was `did`).
- **Typed errors for the new and renamed names.** `InvalidSpaceMac` (was `BadSpaceMac`): MAC header parse errors are `{:error, {:invalid_space_mac, reason}}` (was `{:bad_space_mac, reason}`), a host's refusal is `{:error, :invalid_space_mac}`, and a `key_share` must be a DID. `AccountNotAuthorized` (was `UserNotAuthorized`) and `AppNotAuthorized` from `mint/4` are `:account_not_authorized` / `:app_not_authorized`. `NotAuthorized` (was `NotSpaceOwner`) is `{:error, :not_authorized}`; `InvalidCursor` (now declared on `listRepoOps`, `listRecords`, `listSpaces`, `listMembers`) is `{:error, :invalid_cursor}`; the import refusals `InvalidSpaceMeta`, `InvalidRepoFile` and `RepoMismatch` are typed likewise.
- **STAR bodies are `application/vnd.dasl.star`** (was `application/octet-stream`) for `importRepo` and `importSpaceMeta`; `getRepo` and `exportSpaceMeta` are served with it.
- **Space meta archive writers carry `repoRev`** (was `rev`): `Spaces.SpaceMeta` writers are `%{did:, repo_rev:, data:, space_rev:}`, and an archive keyed `rev` is rejected.
- **`listRecords` dropped `reverse`**, and `Sync.list_records/5` no longer sends it. (`listBlobs` dropped `since` and record-key inputs lost their 512-byte `maxLength`; exosphere sent neither.)
- **Managing apps are `did#serviceId` references.** The reference PDS no longer falls back to a bare DID's `#atproto_pds`, so a `Policy.managed/2` naming a bare DID denies every check. `allowedApps` entries are now `format: uri`.

### Changed (breaking — follows the Spaces alpha at atproto `98ef3a6`, `permissioned-data`, 2026-11-06)
This section supersedes the `679724a` entries below where they overlap (`Spaces.SimpleSpace` is gone entirely).
- **Commits are MAC-authenticated, not signed.** `com.atproto.space.defs#signedCommit{ver, hash, ikm, sig, mac, rev}` is replaced by `defs#commit{ver, repo, space, rev, data}` (`5791385`, 2026-10-27). A repo host authenticates each commit or record it serves with an HMAC-SHA256 keyed by a per-request shared secret: the syncer derives it against the author's new P-256 `#atproto_kem` key (RFC 9180 DHKEM(P-256, HKDF-SHA256)), sends its key share in `Atproto-Space-Want-Mac`, and checks the `Atproto-Space-Mac` answer. `Spaces.Commit.sign/5`, `encode_ctx/2` and signature verification are removed; `Commit.build/2`, `mac/2`, `verify/4` (`:repo_mismatch`, `:space_mismatch`, `:invalid_mac`) and `matches?/2` replace them. New: `Spaces.Kem`, `Spaces.Mac`, `Identity.Document.get_kem_key/1`.
- **`Spaces.Sync` reads that return a commit or record need the author's KEM key.** `get_latest_commit/5`, `list_repo_ops/5`, `get_repo/5` and `get_record/7` take `kem_key:` (`{:error, :missing_kem_key}` without it) and verify the response MAC; `get_record/7` also checks the URI and that the value encodes to the MAC'd CID. `get_repo` drops its `ctx`/`public_key`/`curve` arguments (now `get_repo/5`); `list_records/5` takes `collection:` as an option (now optional upstream) and gains `exclude_values:`; `synced?/2` reads a commit's `data`.
- **`getRepo` serves a STAR archive, not a CAR** (`bf02818`, `13994f1`, `bd58bd8`): the `atproto-space-repo` profile — commit fields as the DRISL metadata, then path/record pairs in strict key-byte order. `Spaces.Repo.serialize/2`, `verify/4` and `read/1` replace `serialize/3`, `verify_car/5`, `decode_car/1` and `fold_index/1`; index-only CARs (`excludeValues` on `getRepo`) are gone upstream.
- **Space credentials bind a P-256 key and are presented with an HTTP message signature, not DPoP** (`b34848587`, `94de8ab02`, `57b24c6`, `7b8e094`, `75e017c`). `Credential.mint/4` takes `key:` (a `Spaces.HttpSignature.generate_key/0` key; was `dpop_key:`), sends `credentialKid` and the optional `delegationToken` in an unauthenticated JSON body (a `nil` delegation asks a public space), checks `cnf.kid`, and returns `%{credential:, key:}`. Every `Spaces.Sync` request now carries `Authorization: Atproto-Space-Credential <jwt>`, `Atproto-Space-Audience` (repo owner, or the authority for space-host methods) and an RFC 9421 `atproto-space-credential` signature. `Token.sign/3` takes `key_id:` (was `dpop_jkt:`); credentials carry `cnf.kid`, live 600s (was 7200s), are refused over 3600s, and are rejected when issued in the future; `jti` is required on every token class.
- **DID document space entries simplified** (`432ef66`): `#atproto_space` and `#atproto_space_host` are dropped. `Token.space_host_aud/1` is `{did}#atproto_pds`; `Document.get_space_host_endpoint/1` is the `#atproto_pds` endpoint and `get_space_signing_key/1,2` the `#atproto` key; delegation tokens and credentials carry `kid: "#atproto"` exactly (`Token.sign/3` refuses a `:kid` for them, `Token.parse/2` returns `:invalid_kid`).
- **`com.atproto.simplespace` is gone; `Spaces.SimpleSpace` is removed** (`7992095`). Spaces are administered with a single `policy` union: `Spaces.Space` (`create_space/5`, `update_space/5`, `get_space/4`, `delete_space/4`, `list_spaces/3`), `Spaces.Policy` (`personal/0`, `member/1`, `managed/2`, `decode/1`), `Spaces.Memberspace` (`put_member/5`, `remove_member/5`, `list_members/4`; `PolicyMismatch`), and `Spaces.Managedspace.check_user_access/6`, where `access` (`:read`/`:write`) is now required. The admin clients accept `session:` (DPoP through `OAuth.Request`, with nonce retries) or `headers:`.
- **`Sync.list_repos/4` entries carry `data:`, not `hash:`** (`5791385`); a pre-rename host's `hash` is not read across.

### Changed (breaking — follows the Spaces alpha lexicons at atproto `679724a`)
- **`Spaces.SimpleSpace.create_space/4` sends `spaceType`, not `type`.** Upstream renamed the field on `com.atproto.simplespace.createSpace` (and the matching filter on `com.atproto.space.listSpaces`) in `e2b4a282f`/`37b3bd51b`, 2026-09-28/29. The positional argument is unchanged; a host still on the old lexicon refuses the new body.
- **`Spaces.Sync.list_repos/4` entries are `%{did:, repo_rev:, space_rev:, hash:}`** — the `rev:` key is gone. Upstream split the entry's single `rev` into the repo's own revision (`repoRev`) and the space host's sequence position (`spaceRev`) in `357c4cee9` (2026-09-30), ordered the listing by `spaceRev`, made `cursor` "repos updated after this space revision", and now returns a cursor on every non-empty page (an empty page ends the walk). A pre-rename host's `rev` is *not* read across: both new keys decode to `nil`. See the function doc for what each revision is for.

### Changed (breaking)
- **`XRPC.Client.procedure/2` sends no body when none is given.** The default `body` is now `nil` (was `%{}`) in `Exosphere.ATProto.XRPC.Client.procedure/4`, the `Exosphere.XRPC.Client.procedure/3` wrapper and `Exosphere.OAuth.Session.procedure/3`, and a `nil` body goes out with no payload and no `content-type`. Every input-less procedure (`com.atproto.server.deleteSession`, `activateAccount`, `requestEmailConfirmation`, …) was being sent `{}`, which the reference XRPC server now refuses with `400 InvalidRequest` ("A request body was provided when none was expected"). An explicit map — `%{}` included — is still sent as JSON, so code that passes a body is unaffected; code that relied on the default to send `{}` to a procedure *with* an input schema must now pass `%{}`. Generated endpoint functions follow suit: an input-less procedure takes no `body` argument (no vendored `app.bsky`/`community.lexicon` procedure is input-less, so no generated module changes).
- **`OAuth.Flow.authorize_url/3` no longer filters the requested scope by the server's `scopes_supported`.** The reference authorization server lists only `atproto` and `transition:*` there — granular scopes (`repo:`, `rpc:`, `blob:`, `account:`, `identity:`, `include:`, and the Spaces `space:` scopes) are parameterised and "can't be enumerated" — so the intersection silently dropped every granular scope a client asked for. The scope (client metadata, or `scope:` — now also accepted as a space-separated string) is sent as-is; it must still contain `atproto`, and the error for one that doesn't is now `{:error, :atproto_scope_required}` (was `{:error, :no_supported_scopes}`, returned when the intersection came out empty).

### Deprecated
- **`OAuth.ServerMetadata.supported_scopes/2`.** Intersecting with `scopes_supported` is the wrong question for atproto (see above); it keeps its behaviour for now and will be removed in a later release.

### Added
- **The Spaces lexicons are vendored** (`com.atproto.{space,memberspace,managedspace,personalspace}.*`, 39 files, from atproto `permissioned-data` at `d4def6e`, the November 12 alpha) under `priv/lexicons/com/atproto/`, so `Lexicon.Registry.load_vendored/0` registers them and consumers can resolve every Spaces method against the corpus. `mix exosphere.lexicons.sync` refreshes them from that pin (never `main`). Their five records generate as `ATProto.Space.Policy`, `ATProto.Memberspace.Policy`, `ATProto.Memberspace.Member`, `ATProto.Managedspace.Policy` and `ATProto.Personalspace.Policy`; the methods stay hand-written in `ATProto.Spaces`.
- **`Crypto.low_s?/2` and `Crypto.to_low_s/2`**: test, and fold, a raw `r || s` signature into canonical low-S form.
- **`XRPC.ServiceAuth`**: mints (`sign/2`, `headers/2`) and verifies (`verify/3`) atproto inter-service auth JWTs per the XRPC spec — `kid` header (default `#atproto`), bare-DID `iss`, `aud` as `did#serviceId`, `lxm`, 60-second `exp`, random `jti` — over the existing JWS/JWK machinery. The spaces admin calls accept it as `service_auth: [iss:, aud:, key:]`, minted per request with `lxm` set to the method.
- **`OAuth.Scope.parse/1` accepts `space?spaceType=…`**, the named form of the space type (`4037310` renamed the scope parameter from `type` to `spaceType`; the positional `space:{spaceType}` form and canonical output are unchanged).
- **Spaces account migration and writer-set management** (`35c0cf1`, `937ddb9`, `840c41e`): `Spaces.SpaceMeta` encodes/decodes the `atproto-space-meta` STAR archive; `Space.export_space_meta/4`, `import_space_meta/4` and `Writes.import_repo/4` move a space and its repos between hosts; `Space.remove_writer/5` prunes the writer set; `Writes.clear_records/5` empties a repo.
- **Spaces credential revocation** (`a571a93fc`): `Credential.notify_credential_revoked/5` (authority side), `decode_revocation/1`, and a `revoked?: fn space, jti -> boolean end` hook on `Credential.verify/2` and `verify_request/2` (`{:error, :credential_revoked}`; hosts keep revocations ≥ 60 minutes).
- **Host-side presentation checks**: `Credential.verify_request/2` verifies a whole credential presentation (scheme, token, RFC 9421 signature against `cnf.kid` accepting high-S, audience); `Credential.presentation_headers/2` builds one.
- **Typed Spaces refusals** (`99bf6e2`): `RepoTakendown`/`RepoDeactivated`/`RepoSuspended` surface as `{:error, :repo_takendown | :repo_deactivated | :repo_suspended}` from `Sync` and `Credential.mint/4` (was `{:http_error, 400}`), and `SpaceDeleted` as `{:error, :space_deleted}` — the renewal failure that tells a syncer to drop the space.
- `Exosphere.ATProto.Star` (STAR archives), `Spaces.StructuredFields` (the RFC 9651 subset the space headers use), `Spaces.Policy.record/1` and `Spaces.Memberspace.member_record/2` (the records published to readers), `Sync.decode_notify_write/1`, `Space.spaces_alpha?/2` (describeServer's `spacesAlpha`, `fb2cf00`), and `Crypto.verify/5` with `allow_high_s:`.
- **`TID.next/1`** — a TID strictly after a previous one (the reference's `TID.nextStr(prev)`), for hosts sequencing `spaceRev`; falls back to `prev + 1µs` when the wall clock is behind the sequence.
- **`Spaces.Commit.sign/5`** takes an `ikm:` option to pin the per-signature nonce for reproducible (test/vector) signing, and **`Spaces.Commit.to_dag_cbor/1`** returns the commit as a DAG-CBOR-encodable map (byte-string fields wrapped). Both are what a host needs to serve commits whose bytes match the reference implementation exactly. *(Superseded: commits are no longer signed and `sign/5` is gone — see the `98ef3a6` section.)*
- **`Spaces.Sync` types the oplog-window error**: a `400 SinceOutOfBounds` from `listRepoOps` surfaces as `{:error, {:since_out_of_bounds, floor}}`, with the retained window's floor parsed (and TID-validated) from the message when the host carries it; other 400s keep `{:error, {:http_error, status}}`.
- encode event-stream frames, to serve subscribeLabels (#38)

### Fixed
- **JWTs were signed high-S about half the time.** `OAuth.JWS.sign/3` used JOSE's ECDSA signer, which does not normalise S, so roughly every other service auth token, space credential, delegation token, client attestation, DPoP proof and client assertion carried the upper-half signature the atproto cryptography spec forbids, and strict verifiers (`Crypto.verify/4`, `@atproto/crypto` by default) refused it. It now folds S into the lower half after signing (`(r, n − s)` is the same signature). Verification is unchanged: `JWS.verify/3` still accepts either half, as the OAuth reference verifier does, and `Crypto.verify/4` still refuses high-S.
- **firehose `#commit` frames omitted `rebase`.** `com.atproto.sync.subscribeRepos#commit` still *requires* the deprecated `rebase` flag, and the reference sequencer always sends `rebase: false`; the reference consumer (`@atproto/sync`) validates every frame against the lexicon and silently drops one that fails, so every commit `Firehose.Message.encode/1` (and therefore `Firehose.Emitter`) produced was discarded by it. Now written as `false`. Decoding is unchanged and accepts frames with or without the flag.
- **firehose frames wrote CBOR `null` for absent optional fields.** `Firehose.Message.encode/1` emitted `prevData: null` (a repository's first `#commit`), `handle: null` (`#identity`), `status: null` (an active `#account`) and `message: null` (`#info`). None of those fields is nullable in `subscribeRepos`, the reference producer omits them, and its consumer's schema rejects the null — so those frames were dropped too. They are now omitted when `nil` (and still decode to `nil`). `since` stays an explicit `null` on a first commit: that field is required *and* nullable. The doc that claimed the reference sends nulls was wrong and is corrected.
- **Spaces session-authenticated requests ignored DPoP nonces.** `Spaces.Writes` with `session:` built its own DPoP proof — never carrying the server's nonce, never retrying a `use_dpop_nonce` challenge — so against a PDS that requires nonces (the reference one does) every write failed with a `401`. It now goes through `OAuth.Request`, the executor the XRPC client and OAuth flow already share (nonce store, fresh proof per attempt, one retry on a challenge). `Spaces.Credential.get_delegation_token/3` gains the same `session:` option; its docs (and `Spaces.Writes`'s, and docs/spaces.md) told callers to send `"Bearer " <> session.access_token`, which a PDS refuses for a DPoP-bound OAuth token. `headers:` still passes through verbatim for other schemes.
- **`Spaces.Repo.serialize/3` encoded the signedCommit's `hash`/`ikm`/`sig`/`mac` as CBOR text strings.** The data model requires byte strings (major type 2); exosphere emitted text (major type 3), so every commit block CID differed from every other DAG-CBOR implementation's, and a reference consumer would reject the block (its schema requires bytes). Our own round-trips never caught it because our decoder accepts both shapes. Found by the new reference corpus, fixed via `Commit.to_dag_cbor/1`, and now pinned byte-for-byte (full and index-only CARs) against `@atproto/space` output. *(The CAR format itself is now retired — see the `98ef3a6` section.)*
- **the Spaces sync client could not read a conforming space host.** Lexicon
  `bytes` in JSON travel as `{"$bytes": b64}` in the standard RFC 4648 §4
  alphabet with optional `=` padding (atproto data model spec), but the client
  assumed a bare base64url string: a conforming value raised (the wrapper map
  never matched the string clause), and the alphabet mismatch silently passed
  values through undecoded whenever the url-safe decode failed. `list_repos/4`,
  `list_repo_ops/5` and — previously not decoded at all — `get_latest_commit/5`
  now decode `bytes` fields per the data model; malformed values surface as
  `{:error, {:invalid_bytes, field}}` instead of a raise or a silent
  pass-through. A bare standard-alphabet string stays readable for hosts
  predating the wrapper; test doubles now emit the conforming wire form.
- let procedure/4 send no body, for procedures with no input (#39)

### Internal
- **The spec pins run offline in the default suite.** They read the vendored Spaces lexicons; an `:external` test checks the vendored copy byte for byte against `d4def6e`, and `EXOSPHERE_SPEC_PINS_REF` still points the checks at upstream.
- **Spaces pins moved to atproto `4037310`** (`atproto-spaces-cleanup`, carrying `atproto-spaces-lexicon-review` `7089c42`). The corpus is regenerated from that tree with `@atproto/star` from `permissioned-data` `98ef3a6` grafted in by the committed `graft-star.mjs`; only `space-meta.json` changes bytes (`repoRev`). The second encoder keys space meta writers `repoRev`, taken from the upstream `listWriters` lexicon because the proposal README (still `0634c26`) says `rev`. The `:external` spec-pins suite reads the lexicons at `4037310` (override with `EXOSPHERE_SPEC_PINS_REF`) and checks the new shapes, notification bodies, auth and STAR encodings.
- **Spaces pins moved to atproto `98ef3a6`.** The reference corpus is regenerated from `@atproto/space`/`@atproto/star` at `98ef3a6` (`commit-mac.json`, `repo-star.json`, `space-meta.json` replace `signed-commit.json`/`repo-car.json`; `lthash.json` is byte-identical; credentials now pin the RFC 9421 presentation signature) and exosphere reproduces every deterministic byte. The G6 second encoder is rewritten from the proposal text at proposals `0634c26` (KEM, MACs, headers, STAR repo and space-meta archives) and re-derives every fixture. The upstream STAR interop fixtures (microcosm.blue/star `41bdec1`, vendored unmodified as atproto does) pin `Star`. The `:external` spec-pins suite follows the new method set and checks `defs#commit` and the policy union.
- **spec pins re-pinned to atproto `679724a`**, and a new check that the `listRepos#repo` fields `Sync.list_repos/4` *reads* are still required upstream (the existing check only covered what we send). (The DPoP → HTTP message signature change and `notifyCredentialRevoked` noted here as unaddressed drift are now followed — see the `98ef3a6` section above.)
- **spaces conformance corpus + G6 second encoder.** `test/fixtures/spaces-corpora/` carries bytes generated by the reference implementation (`@atproto/space` at atproto `787a730`, MIT; regeneration script committed, byte-deterministic), asserted by `test/interop/spaces_corpus_test.exs`: LtHash states/digests, commit ctx/MAC/signature (re-signed byte-identically under RFC 6979), the two-root CARs, and the three credential token classes. `test/support/spaces_spec_encoder.ex` is the ADR-mandated second encoder, written from the proposal README rather than the implementation, differentially checked against the production modules with stream_data. See docs/spaces.md "Conformance".

## [0.7.0] - 2026-11-09

### Added
- verify and sign labels, and subscribe to labeler streams (#37)

## [0.6.1] - 2026-11-09

### Fixed
- keep granular permission scopes when filtering by scopes_supported (#36)

### Internal
- BLAKE3 NIF now ships as precompiled, checksummed artifacts (rustler_precompiled) for Linux, macOS, and Windows targets; a Rust toolchain is only needed to build from source (#32)

## [0.6.0] - 2026-08-30

### Added
- operation construction, signing, submission and audit-log validation (#28)

### Fixed
- put kid on the client assertion header (#30)

## [0.5.0] - 2026-08-26

### Fixed
- vendor the full com.atproto lexicon corpus (incl. moderation defs) (#23)

## [0.4.0] - 2026-08-26

### Added
- ATProto DPoP-bound OAuth client — discovery, PAR, PKCE, sessions (#18)
- lexicon registration, runtime type-checking, and PDS publishing (#19)

## [0.3.0] - 2026-08-25

Spec-conformance pass against the [AT Protocol specifications](https://atproto.com/specs).
Fixes several DAG-CBOR / cryptography correctness bugs (some of which change
wire output or reject previously-accepted input) and adds the AT-URI, NSID, and
record-key primitives plus commit-signature verification.

### Fixed (breaking — output / acceptance changes)

- **MST canonical tree shape.** `MST.build/1` now fills empty layers with
  *shell nodes* (`e: []`, left link only) so every subtree link descends
  exactly one layer, matching the reference implementation. Previously the
  builder skipped layers with no keys, producing **different root CIDs** than
  the reference MST for any record set with a layer gap — meaning commits
  verified against real repositories failed `data_mismatch`. The four interop
  golden vectors have no gaps, so this was only caught live against a real
  41k-record repository, which now rebuilds byte-for-byte to the same root.
  Roots produced by previous versions for gap-trees are not canonical.

- **DAG-CBOR canonical encoding.** `Exosphere.ATProto.CBOR.encode/1` now sorts
  map keys with RFC 8949 *length-first* ordering (shorter keys first, ties
  broken bytewise) instead of pure lexicographic ordering, and encodes CID
  links (tag 42) as CBOR **byte strings** instead of text strings. The previous
  behaviour produced non-spec bytes and therefore **incorrect CIDs** for any
  record containing a map with differing-length keys or a CID link. CIDs for
  such values will change. The manual encoder no longer delegates map/list/CID
  serialization to the `:cbor` library (which neither sorts keys nor emits byte
  strings for binaries).
- **Real CID-link decoding.** `CBOR.decode/1`, `Firehose.Frame`, and `CAR` now
  decode CID links produced by other implementations (byte strings, which the
  `:cbor` library surfaces as nested `%CBOR.Tag{tag: :bytes}`). Previously these
  were silently dropped, so firehose commit operations and record links lost
  their CIDs. Link transformation is centralized in
  `Exosphere.ATProto.CBOR.transform_links/1`.
- **High-S signature rejection.** `Exosphere.ATProto.Crypto.verify/4` now
  rejects non-low-S ("malleable") signatures for both secp256k1 and p256, as
  required by the cryptography spec. Callers relying on high-S signatures being
  accepted will now get `{:error, :invalid_signature}`.
- **Strict TID validation.** `Exosphere.ATProto.TID.valid?/1` enforces the spec
  regex `/^[234567abcdefghij][234567abcdefghijklmnopqrstuvwxyz]{12}$/`,
  including the restricted leading character. Strings that merely base32-decode
  are no longer considered valid.
- **Handle TLD rule.** `Exosphere.ATProto.Identity.Handle.valid?/1` now rejects
  handles whose final (TLD) segment starts with a digit.
- **secp256k1 did:key multicodec.** `Crypto.to_did_key/2`, `to_multibase/2`,
  `from_did_key/1`, and `Identity.Document` now use the correct unsigned-varint
  multicodec prefix `0xe7 0x01` for secp256k1 (previously a bare `0xe7`). The old
  encoding was self-consistent but **not interoperable** with other atproto
  implementations; secp256k1 `did:key` strings produced/parsed before this change
  were wrong. Verified against the interop crypto fixtures.
- **NSID length rule.** `NSID.valid?/1` no longer imposes a 253-character cap on
  the domain-authority portion (only the spec's 317-character total and the
  per-segment rules apply), matching the interop `nsid_syntax` tables.
- **AT-URI fragments.** `AtUri.parse/1` now rejects URIs with more than one `#`,
  empty fragments, and fragments containing whitespace, matching the interop
  `aturi_syntax` tables.

### Added

- **Lexicon integration feedback fixes** (from the first host-app integration):
  - `Registry.register/1` unwraps `%Lexicon.Schema{}` structs instead of
    storing them where parsed IR belongs (registering a schema used to
    poison the registry — every later validation failed).
  - `strict: true` validation now errors on refs (and union refs) whose
    target lexicon is not registered; the permissive mode still skips
    them, and the `Validator` moduledoc says so.
  - `Registry.load_dir/1` registers a directory of lexicon JSON (host
    apps no longer hand-roll parse-and-register); `load_vendored/0` is
    defined in terms of it. `register_all/1` accepts the
    `%{nsid => lexicon}` map `Parser.parse_dir/1` returns.
  - Implemented the remaining spec string formats — `language`, `tid`,
    `record-key`, `at-identifier` — and `mix exosphere.lint.lexicons`
    warns on string formats outside the spec set (typos included).
  - Record `key` validated against the spec values (`tid`, `nsid`,
    `any`, `literal:<value>`) instead of "any non-empty string".
  - `Schema.new/1` returns an error tuple for malformed top-level keys
    instead of raising.
  - `Lexicon.publish(session, schema)` / `delete(session, nsid)` read
    the PDS URL and DID from the session (`session.pds`/`session.sub`);
    the explicit-argument arities remain.
  - `Lexicon.validate_with/2,4` type-checks against a schema (or its
    parsed IR) without registering it.
  - `Resolver.list/3` returns `{:ok, %{schemas: ..., invalid: ...}}` so
    it composes with `with`.
  - `mix exosphere.gen.lexicons --dir/--out/--namespace/--map` for host
    apps: `--dir` scopes generation to the app's own lexicon directory
    while the vendored corpus — resolved absolutely from the exosphere
    dependency's priv, not the caller's relative path — is parsed for
    ref resolution. Refs into the corpus point at the library's
    compiled modules instead of generating duplicates under the host
    namespace (a record referencing
    `com.atproto.repo.strongRef` gets `Exosphere.ATProto.Repo.StrongRef`).
    `--out` sets the output tree (default `lib/exosphere`),
    `--namespace` the module root (default `Exosphere`), and
    `--map authority=Suffix` (repeatable) strips host authority
    segments the way the built-in rules do for `app.bsky`
    (`--namespace Oysters --map pub.oysters=Lexicons` →
    `Oysters.Lexicons.Post`). `Generator.generate/2` exposes the same
    via `base:`/`seeds:`/`rules:`/`external:` opts. Unresolved-ref
    warnings are scoped to the seeded lexicons when generating from
    `--dir`.
- **Lexicon registration, type-checking, and publishing** — first-class
  lexicon support beyond compile-time codegen:
  - `Exosphere.Lexicon` — entry point: `register/1`, `validate/3`,
    `publish/4`, `delete/4`.
  - `Exosphere.Lexicon.Schema` — the `com.atproto.lexicon.schema` record
    type: builds and validates lexicon documents against the meta-rules
    (lexicon version, NSID id, single primary def, record `key`, ref
    targets), round-trips wire records, and derives the record key (the
    NSID) for publishing.
  - `Exosphere.Lexicon.Validator` — runtime validation of wire-format
    values against parsed lexicon IR: required/nullable distinction,
    unknown fields ignored permissively (or `strict: true`), open/closed
    unions with `$type` discrimination, byte-vs-grapheme string limits,
    format checks (datetime, at-uri, nsid, did, cid, ...), cross-lexicon
    ref resolution, and data-model conformance.
  - `Exosphere.Lexicon.Registry` — process-free runtime NSID → lexicon
    registry (`:persistent_term`), loadable from the vendored corpus;
    `validate/3` type-checks by NSID, with an `optimistic: true` mode
    mirroring PDS fail-open behavior.
  - `Exosphere.Lexicon.Resolver` — fetch published lexicons: `fetch/4`
    via `com.atproto.repo.getRecord`, `list/3` via `listRecords`, and
    `resolve/2` via NSID authority (DNS TXT `_lexicon.<domain>` → DID →
    PDS), per the lexicon resolution spec.
  - `mix exosphere.lint.lexicons` — lints lexicon JSON documents against
    the spec rules (via `Parser` + `Schema.validate_document/1`) with
    style-guide warnings (missing descriptions); `--strict` fails on
    warnings too.
  - `mix exosphere.gen.lexicons --from did:plc:… [--pds …]` — vendors a
    repo's published lexicons then generates typed modules for them;
    unresolved corpus refs now print warnings instead of silently
    degrading to `term()`.
  - Vendored `com/atproto/lexicon/schema.json` (the meta-schema itself).
- **Repository verification pipeline** — the trustless read path:
  - `Exosphere.ATProto.Repo.verify_checkout/3` — downloads
    `com.atproto.sync.getRepo` from a PDS, reads the record set out of the
    MST, confirms it against the commit's signed root, resolves the DID
    document, and verifies the commit signature. Returns the full
    `path => CID` record set with the commit revision. Verified live against
    a real 41k-record repository (root + signature both check out).
  - `Exosphere.ATProto.Repo.Commit.verify_checkout/2` — the structural half:
    blocks ↔ signed MST root, returning the record set. Catches hostile
    non-canonical trees served under a signed root CID.
  - `Exosphere.ATProto.Firehose.Message.verify_commit/1` — verifies a
    `#commit` message's incremental CAR against its MST root (succeeds when
    all referenced nodes are present, e.g. initial snapshots; reports
    `{:missing_block, cid}` otherwise).
  - `Exosphere.ATProto.CAR.decode_full/1` — CAR archive → header roots (as
    CIDs) + block map; `decode/1` is unchanged and delegates.
  - `Exosphere.ATProto.MST.from_repo_car/1` — record set straight from a
    repository CAR (bytes or decoded form).
- **Lexicons hexdocs guide** (`docs/lexicons.md`, wired into `mix docs`
  extras) — the developer guide for the lexicon workflow: authoring and
  meta-rule validation, linting, registration and validation semantics
  (permissive vs strict, unresolved refs), publishing and safe
  modification (spec evolution rules), fetching/resolution, host-app
  code generation, and the limits of what schemas can express.
- **Firehose hexdocs guide** (`docs/firehose.md`, wired into `mix docs`
  extras) — a standalone page covering consumer setup, message types, record
  extraction, verification, cursors/reconnection, and production tips.

- `Exosphere.ATProto.AtUri` — parse/validate/render `at://` URIs (authority,
  collection, rkey, fragment), with the authority validated as a DID or handle.
- `Exosphere.ATProto.NSID` — NSID syntax validation and parsing.
- `Exosphere.ATProto.RecordKey` — record-key syntax validation.
- `Exosphere.ATProto.Repo.Commit` — verify a repository commit's signature
  against a public key (`verify/3`) or a DID document's signing key
  (`verify_with_document/2`), tying together `CBOR`, `Crypto`, and `Identity`.
- Firehose `#account` (hosting status) and `#sync` event decoding in
  `Exosphere.ATProto.Firehose.Message`; the optional `handle` field on
  `#identity`; and `prev_data` (MST root) on `#commit` plus `prev` on commit
  operations.
- **Interop conformance suite** (`test/interop/`) running Exosphere against a
  vendored, pinned snapshot of
  [`bluesky-social/atproto-interop-tests`](https://github.com/bluesky-social/atproto-interop-tests)
  (CC0): syntax tables (handle, DID, NSID, record-key, TID, AT-URI), the crypto
  signature fixtures (valid, high-S, and DER-encoded), and the DAG-CBOR
  data-model fixtures (exact bytes + CID). Documented gaps (general CID-string
  syntax, full record/data-model validation) are tracked as skips.
- `Exosphere.ATProto.MST` — Merkle Search Tree support: `build/1` constructs an
  MST from `path => CID` entries (returning the root CID and encoded node
  blocks), `read/2` walks a tree from a root CID and block store back into a
  `path => CID` map (accepting raw bytes or decoded nodes), and `depth/1` /
  `valid_key?/1` expose the layer algorithm and key validation. Verified
  byte-for-byte against the atproto interop root-CID vectors. Hardened after
  review: `read/2` detects cycles in hostile block data (`{:error, {:cycle, cid}}`)
  instead of recursing forever; `build/1` rejects duplicate paths with conflicting
  CIDs (`{:error, {:duplicate_key, key}}`), dedupes identical entries, returns
  `{:error, {:invalid_entry, term}}` for non-pair input instead of raising, and
  validates keys with the full `NSID` / `RecordKey` grammars (stricter than the
  previous charset check). Key depths are computed once per build instead of
  once per layer comparison.
- `Exosphere.ATProto.Repo.Commit.verify_data/2` — confirm a commit's `data`
  (MST root) matches a set of records, completing repository verification
  alongside `verify/3`.
- repository verification pipeline + MST canonical shape fix + firehose guide (#9)
- data-model validation, README verification quickstart, CI matrix 1.20 (#11)
- bump the README install snippet when cutting a release (#12)
- lexicon-driven code generation for bsky + community types (#13)

### Changed

- `Exosphere.ATProto.HTTP` now follows GET/HEAD redirects (301/302/303/307/308,
  up to 5 hops; disable with `follow_redirects: false`). A relay answering
  `getRepo` for a repo it doesn't host with a 302 to the real PDS is normal,
  and the verification pipeline depends on following it. Response bodies are
  also received with batched mailbox drains.

- **`fresh` replaced with `websockex` (~> 0.5).** Fresh is unmaintained (last
  release April 2024) and its mix.exs no longer compiles on Elixir 1.20.
  `Exosphere.ATProto.Firehose.Consumer` keeps the same public API and
  callback semantics; WebSockex answers protocol-level pings and reconnects
  automatically on disconnect (replaying the original subscription URL).
  Verified live against `wss://bsky.network`. Also fixed a latent compile
  error in the `#error`-message path (`stats` was unbound) that had been
  masked by stale build caches.
- `Exosphere.ATProto.Identity.Document.get_handle/1` now extracts the handle via
  `AtUri` parsing rather than naive string-prefix stripping.
- `Exosphere.ATProto.Firehose.Message` documents `#handle` and `#tombstone` as
  deprecated (superseded by `#identity` and `#account`); they are still decoded
  for backwards compatibility. Commit operations gained a `prev` field and the
  commit map gained `prev_data`.

### Fixed
- run the release pipeline on GITHUB_TOKEN with a deploy key for pushes (#15)
- harden firehose reconnect, socket cleanup, DID injection, and validation edges (#14)
- normalize the deploy key secret and validate it before pushing (#16)
- repair cut workflow, key parsing, and backfill lost entries (#17)

### Internal

- Corrected the canonical CID example in `CID`/`CBOR` moduledocs
  (`{"hello":"world"}` → `bafyreidykglsfhoixmivffc5uwhcgshx4j465xwqntbmu43nb2dzqwfvae`);
  the previous value was wrong and never exercised by a doctest.
- Added `elixirc_paths` for `test/support` (interop fixture helpers).
- Bumped `credo` to 1.7.19 (fixes Elixir 1.20 crashes in its token analysis)
  and pinned three `size(...)` variables in `CAR` that Elixir 1.20 flags as
  warnings, restoring a clean `--warnings-as-errors` build.
- New `test/support/repo_car.ex` builder constructs complete signed repository
  CARs (records → MST → signed commit → CARv1) entirely offline, so the
  verification pipeline is tested without network access. A shell-node
  regression test pins the canonical tree shape.
- `mix compile --warnings-as-errors`, `mix credo --strict`, `mix dialyzer`, and
  `mix format --check-formatted` all clean. Test suite at 158 tests, 0 failures
  (1 pre-existing skip).
- cut releases from main via changelog queue and mix tasks (#8)
- fix Dialyzer CI failing on open PRs (#7)

## [0.2.0] - 2026-04-28

Hardening pass following a full package audit. Several public functions in
`Crypto` and `CBOR` now return `{:error, reason}` tuples instead of raising or
silently corrupting state, which is a breaking change for callers that only
matched on `{:ok, _}`.

### Added

- `Exosphere.ATProto.Base58` — extracted from `Crypto` into its own module so
  the published library no longer pollutes the top-level `Base58` namespace.
- `Exosphere.TID` facade now delegates `generate_for/1`, `valid?/1`, and
  `compare/2` (parity with `Exosphere.ATProto.TID`).
- `Exosphere.ATProto.CBOR.transform_after_decode/1` now has a fallback head
  for tag-42 values without the `0x00` multibase prefix, matching the
  behaviour of `Frame` and `CAR`.
- 16 tests covering `Crypto`: keypair generation, sign/verify round-trips for
  secp256k1 and P-256, low-S property, did:key round-trips, and error paths.

### Changed (breaking)

- `Exosphere.ATProto.Crypto.to_did_key/2` and `to_multibase/2` now return
  `{:error, :invalid_public_key}` for malformed inputs instead of raising
  `FunctionClauseError`. Callers that only matched `{:ok, _}` must add an
  error clause.
- `Exosphere.ATProto.Crypto.from_did_key/1` now distinguishes
  `:invalid_did_key_format` (missing `did:key:` prefix) from
  `:unsupported_multibase` (wrong/missing `z` prefix).
- `Exosphere.ATProto.CBOR.encode/1` no longer accepts the `:canonical` option
  (it was dead — both branches did the same thing). Encoding is always
  canonical. Calls passing the option will fail with an arity error.
- `Exosphere.ATProto.Firehose.Consumer` no longer swallows exceptions raised
  by user-supplied `:on_event` callbacks. A crashing callback now crashes the
  consumer (which Fresh restarts and reconnects). The module documentation
  states this contract explicitly.

### Fixed

- `Exosphere.ATProto.Firehose.Message.extract_records/1` no longer crashes
  with `MatchError` on malformed op paths (paths missing `/` or `nil`).
  Malformed entries are logged and dropped.
- `Exosphere.ATProto.CBOR.encode/1` no longer raises an internal
  `ArgumentError` and recovers it via string matching. Floats are rejected
  with `{:error, :floats_not_allowed}` returned directly.
- HTTP `User-Agent` header is now `Exosphere/<version>` (was a stale
  `MediaLibrary/0.1.0` string from a previous project).
- Example NSID in `Exosphere.ATProto.Repo` moduledoc now uses
  `app.bsky.actor.profile` instead of a stale `media.library.profile`.
- `Exosphere.TID.to_datetime/1` typespec narrowed to
  `{:ok, DateTime.t()} | {:error, :invalid_tid}`.

### Removed

- Dead legacy clause in `Exosphere.ATProto.CID.decode/1` that could never be
  reached.
- Top-level `Base58` module (moved to `Exosphere.ATProto.Base58`).
- `:canonical` option from `Exosphere.ATProto.CBOR.encode/1`.

### Internal

- Resolved all 8 `Credo --strict` `Design.AliasUsage` findings across
  `cid.ex`, `firehose/frame.ex`, and `xrpc/client.ex`.
- Bumped `ex_doc` from `~> 0.31` to `~> 0.40`.
- Tooling baseline: `mix compile --warnings-as-errors`, `mix credo --strict`,
  and `mix dialyzer` are all clean. Test suite at 44 tests, 0 failures.

## [0.1.0] - 2026-04-28

Initial release.
