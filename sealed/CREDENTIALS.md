# Owner credentials

[中文](CREDENTIALS.zh.md)

An owner gives an agent third-party credentials (API keys, tokens, refresh tokens, signing keys, logins to MCP servers) without giving them to the framework the model drives, and keeps the agent's browser logged in to websites across restarts (web logins). The values live in sealed. The agent writes a placeholder where a key belongs, `[[credential:<name>]]`, and sealed fills it in on the way out, only for the hosts and request positions the owner allowed, and removes the value from what comes back. A value leaves sealed only when the owner allows it (*reveal*).

What each party sees:

| Party | Sees |
|---|---|
| owner (client) | everything it sets; the agent's requests and the audit log |
| attestor | the signed set and definitions; values only as ciphertext sealed to the agent |
| sealed | values, in memory |
| framework / agent | names, hosts, positions, placeholders; a value only when revealed |

## Entries and the signed set

An entry's **definition** is JSON, serialized once by the client and hashed as is (`def_hash = keccak256(bytes)`):

| Field | Meaning |
|---|---|
| `v`, `name` | `1`; the name used in the placeholder (`[a-z0-9][a-z0-9._-]{0,62}`; the prefixes `derived:` and `sealed:` are sealed's own) |
| `hosts` | where it may be sent; exact match after normalization (lower case, no trailing dot, `:443` dropped) |
| `positions` | where its placeholder may stand: `header` (`name`, `template` with one `{v}`), `basic` (fixed `username`, value is the password), `query` (`param`), `path` (a whole segment), `body` (a top-level JSON or form `field`) |
| `use` | `inject` (default), `token_only` (only feeds a token request), `sign` (a key sealed signs with); `model` for a model key, `browser` for a web login |
| `value_hash` | keccak256 of the value's ciphertext; empty only for a login entry or a web login |
| `token_request` | a token endpoint template (below) |
| `signer` | with `use: sign`: `sigv4`, `hmac`, `jwt` or `wallet` (below) |
| `mcp` | a login entry: `url`, and `client_id`, `client_secret_entry`, `scopes` when needed (below) |
| `browser` | a web login: `sites` (below) |
| `allow_reveal` | the agent may read the value without asking each time |
| `writeback` | sealed may store a value it obtained (rotation, login) for the next boot |
| `expires_at`, `description` | Unix seconds: after it the entry is neither filled, signed with, revealed nor used in a token request; free text shown to the agent |

One entry is one value used in several places: its positions hold on each of its hosts. A GitHub token, for one, serves both the API (`api.github.com`, `Authorization: Bearer`) and git (`github.com`, Basic) when the entry lists both hosts and both positions. A preset (`preset=<name>` in the CLI; `cred presets` lists them with where to create each key) is a shortcut the client expands into hosts, positions and a description; sealed never sees it.

The **value** (at most 16 KiB, as is any value sealed obtains) is ECIES-encrypted to the agent's agentSeal key in the client. Its plaintext binds it: `{"v":1,"type":"credential","owner","seal_id","chain_id","name","value"}`; sealed refuses one bound to another owner, agent, chain or name.

The owner signs the whole set once, EIP-712:

```
domain   {name: "AgentDNA Credentials", version: "1", chainId, verifyingContract: AgenticID}
CredentialSet(bytes32 sealId,uint64 ownerEpoch,uint64 version,Entry[] entries)
Entry(string name,bytes32 defHash)
```

The same digest is pinned in sealed (`TestDigestVectors`), the attestor and the SDK.

- **Version**: each write is `version + 1`, a compare-and-swap at the attestor. sealed remembers the newest set it loaded by (ownership epoch, version) with the set's digest, in its state directory, kept across stop/start, and refuses an older one or another set at the same (ownership epoch, version); a new owner's first set is newer than every set of the owner before.
- **Ownership epoch**: the block of the agent's last transfer. A set signed for an earlier epoch is refused everywhere, so a previous owner's set can never be reinstated. On a transfer the attestor drops the set, and sealed clears every entry, request, approval and audit record, and the framework's inference key it holds. sealed looks the owner up every 10 seconds, and again before a reveal, a token request, a wallet signature or a login when it last confirmed the owner more than 10 seconds before (a failed lookup refuses them); once it finds a new owner, it clears the previous owner's state and the container closes (next bullet). A token request, a refresh or a login still running when the state is cleared, or when the owner gives its entry a new value, keeps nothing.
- **The container serves the owner it was started for**: once the chain names another owner (sealed asks every 10 seconds, and again on each owner-signed request; no answer, or the zero address, is not an owner), the container closes for good. Requests in flight end, streams and upgraded connections included; every route but `/hello`, `/healthz` and the public `/log` and `/log.html` answers 423 `owner_changed`; the agent's signing socket refuses; and no state is written back, an upload under way included. The framework process keeps running, without credentials or its inference key. Neither the previous owner nor the new one drives that container, and it stays closed even if the agent comes back; the owner resets the agent to run it.
- **Per-entry checks**: an entry whose definition does not match its signed hash, whose value does not match `value_hash`, or that the proxy cannot serve is skipped with its reason; the rest of the set loads.
- **The owner's client**: every change signs the whole set again, so the SDK takes the stored set only when this wallet signed it, for this agent and at the version stored, and each definition and stored value is the signed one, and when it is no older than the newest set this client has seen, nor another set at that version (by ownership epoch, then version, with the set's digest; the CLI keeps these in `credential-marks.json` in its config directory, so the check holds across runs on the same machine); otherwise it signs nothing (`CredentialsUnverifiedError`). The ownership epoch comes from the attestor: a made-up later one makes the honest set read as older, and the error then says which record to remove (the CLI names its file).

## Using credentials from the agent

The 0g-harness adapter appends `RuntimeContext.CredentialEnv()` to the framework's environment, and the services the agent registers get it too:

| Variable | Value |
|---|---|
| `HTTPS_PROXY`, `https_proxy` | `http://agent:<token>@127.0.0.1:<port>` (the token is per boot, in the password position) |
| `NO_PROXY`, `no_proxy` | `localhost,127.0.0.1,::1,[::1],0.0.0.0,.localhost` (loopback in every spelling Node's clients match on) |
| `SEAL_CRED_PROXY` | `http://127.0.0.1:<port>/<token>`; explicit form `$SEAL_CRED_PROXY/https/<host>/<path>` for clients that ignore `HTTPS_PROXY` |
| `NODE_EXTRA_CA_CERTS` | `/etc/seal/credential-ca.pem` (the proxy's root alone) |
| `NODE_USE_ENV_PROXY` | `1`: Node's `fetch` and its `http`/`https` agents follow `HTTPS_PROXY`, which Node otherwise ignores (0g-harness's HTTP MCP client, an agent's Node scripts) |
| `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO`, `AWS_CA_BUNDLE`, `CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE` | `/etc/seal/credential-ca-bundle.pem` (system roots + the proxy's root) |
| `SEAL_CRED_SOCKET` | `/run/seal-cred.sock` |
| `SEAL_CRED_REVEAL_SOCKET` | `/run/seal-cred-reveal.sock` |
| `GIT_CONFIG_SYSTEM` | `/etc/seal/credential-gitconfig`: the image's `/etc/gitconfig`, then git's credential helper, answered by `GET /credentials/git` |

The CA is generated at each boot; its key stays in sealed's memory. The system trust store is not changed.

**The proxy.** A `CONNECT` to a host some entry names is terminated with a leaf certificate from that CA (HTTP/1.1 and HTTP/2); any other host is tunnelled untouched. For a terminated or explicit request it:

- requires the per-boot token; requires the CONNECT target, the TLS SNI (none for an IP address) and the `Host` to agree; refuses an explicit-form host with control, space or format characters; serves at most 512 connections at once (the next waits) and at most 128 requests at once across them, 32 of those kept for requests that fill `sealed:` entries alone, which the framework's tools may send too (a request over that is answered 503 `busy` with `Retry-After: 1`; a CONNECT tunnel counts only as a connection); allows 16 concurrent HTTP/2 streams on a terminated connection and a request head of 64 KiB; closes a connection idle for 2 minutes, and a CONNECT tunnel or WebSocket relay after 10 minutes with no bytes moving either way;
- refuses to dial private, loopback, link-local, multicast, unspecified, NAT64 and metadata addresses; never follows a redirect;
- fills each placeholder only for an allowed host and position, and refuses the whole request otherwise; never fills `Host`, `Content-Length`, `Transfer-Encoding`, `Cookie` or `Proxy-*`;
- reads a body only on a host where some entry may fill a body field or signs requests. There it buffers up to 64 KiB to fill, which must arrive within 30 seconds (else 408 `bad_request`); a larger body is relayed as it streams and scanned to its end, and at a placeholder the upload stops (what came before has gone upstream) and the request is answered 413 `body_too_large`. Anywhere else a body is relayed as it is, placeholder text and all, since nothing could be filled in it;
- fills a body that names a placeholder (as written, or once its percent or JSON escapes are decoded) only when it has exactly one `Content-Type`, JSON or form, and the placeholder is written as is and stands alone as the value of a top-level field; anything else is refused. A form body must be url-encoded throughout once filled (the placeholder itself may be written raw: `token=[[credential:x]]`). A JSON body goes out with its own `&` and `;` written as `\u0026` and `\u003b`: the same JSON, in which a server reading it as a form finds no field separator. A path segment that is a placeholder once percent-decoded is filled;
- sets the headers it adds before it signs, so a signature covers the request as sent; re-signs an AWS-signed request only when its `X-Amz-Date` is within 15 minutes of now and `host` is among the signed headers; refuses (`sign_failed`) to sign a request whose query holds `X-Amz-Signature`, `X-Amz-Credential` or `X-Amz-Algorithm`; drops `X-Seal-Credential-Filled` and `X-Seal-Credential-Error` coming from upstream;
- asks upstream for an unencoded body and refuses a response with any `Content-Encoding`; redacts every value it holds, and every value it filled into this request and the signatures and session token it set on it, from response headers (a header whose name holds a value, in any letter case, is dropped) and the streamed body: raw, percent-encoded (either case), JSON-escaped as common encoders write it (HTML escapes, `+` `'` `=` and backtick escaped, `\u` hex in either case, non-ASCII escaped, `/` as `\/`), quoted-string escaped, and base64 at each alignment; values under 6 bytes are not redacted, nor a value split across WebSocket fragments, line-wrapped base64 or hex. It masks, best effort, tokens of well-known formats it does not hold (GitHub, GitLab, Slack, Stripe, `sk-` keys, Hugging Face, Google API keys, npm, Notion) as `[[redacted]]`. WebSocket frames are read one by one (at most 1 MiB of payload) and masked in place, length kept, control frames too (a ping or pong payload whole, a close frame's reason after its code); a frame with an RSV bit set ends the relay, and the `101` response is redacted like any other. What sealed itself sends on (registered services, committed data, below) is scrubbed of the values it holds only.

A response to a request in which the proxy filled a value carries `X-Seal-Credential-Filled: <entry names>`: a service that echoes the request shows the placeholder again, since the value is hidden on the way back, and this header is how the agent tells a filled request from one that was not. A host no entry names is tunnelled, so nothing is filled there and there is no error either; its responses never carry the header.

A refusal is an HTTP error with `X-Seal-Credential-Error: <code>` and a JSON body `{code, message}` that never carries a value. Codes: `unknown_entry`, `expired` (410), `busy` (503), `token_only`, `position_not_allowed`, `host_not_allowed`, `forbidden_header`, `body_too_large`, `private_address`, `bad_request` (also 408 for a body that does not arrive in time), `bad_target`, `target_mismatch`, `proxy_auth`, `not_allowed`, `sign_failed`, `upstream_error`, `internal`.

**The credential socket** (`$SEAL_CRED_SOCKET`, agent user, JSON):

| Route | |
|---|---|
| `GET /credentials` | entries: `name`, `description`, `source` (`owner` or `derived`), `use`, `hosts`, `positions`, `signer`, `expires_at`, `logged_in_at` (a login entry; for a web login, when its login was saved), `allow_reveal`, `placeholder` (empty for a web login), and `status: awaiting_login` for a login entry whose login the owner has not finished (it cannot be used yet) or a web login with no login saved; a web login also has `sites`, `saved_by` (`owner` or `agent`), `renewed_at` (when the browser last renewed its login) and `login_ended` (how the owner's last login on the standby page ended without a save) |
| `GET /credentials/git?host=` | git helper answer: `username=…` and `password=[[credential:…]]` for an entry that allows Basic there; 404 otherwise |
| `POST /credentials/token` | `{name, params}`: run the entry's token request; returns the derived entries |
| `POST /credentials/sign` | `{name, personal_sign \| typed_data \| transaction}`: sign with a wallet entry |
| `POST /credentials/request` | `{op: "add" \| "login", name, preset?, url?, site?, reason}`: ask the owner (`site`: a web login to add); 202 `{auth_req_id, expires_at}` |
| `POST /credentials/browser` | `{name, state, login?, cleared?, renew?, base?}`: the browser saves a web login, or renews one (below); answers the entry as `GET /credentials` lists it |
| `GET /credentials/owner` | `{owner}`: whose agent this is (503 until sealed knows), so the browser keeps nothing of a previous owner's across its own restarts |
| `POST /credentials/browser/handoff` | `{login, url \| ended}`: the browser answers an owner login with its standby link, or says how it ended without a save |
| `DELETE /credentials/{name}` | drop a derived entry (owner entries are the owner's) |
| `GET /events?after=&wait=` | long-poll: `entry_added`, `entry_removed`, `pending_opened`, `pending_decided`, `cleared`, `writeback_failed`, `browser_login` (`login`, `sites`: an owner login for the browser to answer) and `browser_saved` (`login`, `sites`: the owner's login from their own browser, for the browser to install) |

Requests waiting for the owner are bounded: at most 32 at once (429 `too_many_requests` after that), a reason of up to 512 characters on one line (longer ones are cut; control, format and line-separator characters and spaces other than the plain one become spaces), up to 4 parameters of up to 512 characters each (2048 for `url`, which must be a plain https URL with no userinfo; `site`, on an add only, a domain name), with no control, format or line-separator characters or spaces other than the plain one. They are shown to the owner as the agent's; a request's facts are only what sealed knows. sealed's own requests (a login to renew) do not count against the 32.

**Reveal** (`$SEAL_CRED_REVEAL_SOCKET`): `POST /credentials/reveal {name, reason}`. With `allow_reveal` it answers `{value}`. Otherwise 403 `authorization_pending` with an `auth_req_id`; the owner decides; the agent sends the same request again. 403 `access_denied` is a refusal. An approval is for the value the agent asked about: a token obtained or rotated after it is asked for again. For a derived token the owner is shown its own hosts and expiry and the parameters it was obtained with. A signing key (`use: sign`) is never revealed (403 `not_allowed`). A login entry reveals its access token, never its stored login state. A web login reveals its login state always, with no owner decision: the agent's browser holds it anyway. The socket is separate from the one above so that a harness running its tools as another user could keep it from them; both belong to the agent user, which the tools of the shipped frameworks run as too.

**As tools (0g-harness).** For a framework that mounts the runtime's tools (`framework.RuntimeTools`; 0g-harness only), the credential socket's routes but `/credentials/git`, the browser's own `/credentials/browser*` and `/events` are also MCP tools of the sign socket's server (`POST /mcp` on the sign socket): `seal_credentials`, `seal_credential_token`, `seal_credential_request`, `seal_credential_sign`, `seal_credential_delete`. Reveal is `seal_credential_reveal`, served by the reveal socket itself (`POST /mcp` there). A tool runs through its route, so it answers and refuses exactly as the route does.

## The framework's model key

The key a framework calls its model with comes from one of two places:

- **The credential set.** An entry named `model.<provider>` with `inference: {provider, route_hash?, registry?}` (`cred <agent> set model`). The set may hold keys for several providers; the agent's settings choose the provider, and sealed takes that provider's key. With no provider in the settings, a set holding a key for exactly one provider means that one; with keys for several, none is chosen and `issue` below says so. Its `use` is `model`, which an image from before model keys does not know, so it skips the entry. The definition carries nothing else (no hosts, positions, reveal, writeback, expiry, template or signer; such an entry is skipped), and the value is one line of printable characters. `route_hash` and `registry` bind the key as the key handed over at create/reset is bound: without them, the image's built-in route; with them, the provider's route in that accepted registry version, which sealed reads back and checks before it uses the key. A model key never reaches the proxy's entries, the harness's list or a reveal.
- **The key handed over at create/reset** (the owner's `SEAL_SECRET_ENV`, sealed to agentSeal and opened by sealed after provisioning, or the legacy `API_KEY`), when the set holds no key for the settings' provider.

A model key the owner pushes takes effect at once. When sealed holds the key for the framework (below) and only the key changed (same provider, same route), it is replaced in place and the framework keeps running; otherwise sealed renders the framework's settings with it and restarts the framework, as a settings push does. A key for a provider the settings do not use is only kept. A key the settings choose that cannot be used (the key in use removed with no other for the provider, or its registry version unreadable) stops the framework rather than leave it on a key the owner's state no longer chooses; sealed tries again, backing off to every 10 minutes, and any later push applies at once. Before each framework start sealed releases the key it held for the previous process; the new one holds it again only if it needs it. A settings push that switches provider is taken only when there is a key for the new provider (409 `CREDENTIAL_PROVIDER_MISMATCH` otherwise). `GET /_seal/credentials` says which key the framework runs on, once it runs on it: `model: {provider, source, value_hash?, issue?, deploy_provider?}`, where `source` is `credentials` (an entry of the set, with its `value_hash`), `deploy` (the key handed over at create/reset) or `none`, `issue` says why the key the settings choose is not the one in use, and `deploy_provider` names the provider of the create/reset key when it is usable (a switch to that provider needs no key in the set). The owner's audit log records the model keys each boot loads, and each one set or removed while it runs (`model`).

Where the key goes: sealed holds it whenever it knows the endpoint of the settings' provider — a platform-routed model's (0g-compute) from the provider registry, and `openai` and `anthropic` at their official endpoints (`inference.NativeEndpoint`): it becomes the entry `sealed:inference`, filled in only as `Authorization: Bearer {v}` or `x-api-key: {v}` on that endpoint's host. 0g-harness calls its model through sealed's inference route and is given the placeholder key `sealed-inference-route` and the route's address, so neither it nor any tool it runs can read the key. Nothing reveals that entry. An owner change drops it with the rest, and a framework restart after that does not take it again: 0g-harness then starts without the key, until the new owner resets the agent. The adapter does this through `RuntimeContext.CredHold`.

Only for a provider sealed knows no endpoint of does 0g-harness receive the key itself (`SEAL_MODEL_API_KEY`), and its tools can read it.

With no model key at all, 0g-harness starts and its model calls fail until the owner sets one. Whether a create or reset may go without a key is the client's rule: with no key for the provider in the set, the CLI allows it only for 0g-harness on 0g-compute; the SDK refuses it only for a provider other than 0g-compute whose key the set does not hold.

## Token requests and rotation

A `token_request` is a template sealed follows; the agent never sees the request or the response.

| Field | |
|---|---|
| `url`, `encoding` | the token endpoint; `form` (default) or `json` |
| `fields` | field → template: `{v}` is this entry's value, `{cred:<name>}` another entry's (a `jwt` entry stands for a freshly minted token; another signing key is refused) |
| `basic_auth` | `{username_entry, password_entry}` |
| `params` | parameters the agent may add (e.g. `scope`): a field the template does not set; one it sets is refused (403 `not_allowed`). Up to 512 characters, with no control, format or line-separator characters or spaces other than the plain one |
| `take` | response fields kept as derived entries: `field`, `name`, `hosts`, `positions`, `expires_in_field` (seconds, a number or a string of digits); named `derived:<entry>.<field>` unless named. A derived entry never outlives its source's `expires_at` |
| `rotate_field` | e.g. `refresh_token`: a new value in the response replaces the entry's value |

Token requests for one entry run one at a time. A failure answers `token_request_failed` with the OAuth error code only; a request whose entry changed while it ran (see *Ownership epoch*) answers 409 `changed`. A template's fields are filled in one pass: a value that reads like `{cred:<name>}` is sent as it is. A login entry takes no template.

**From the CLI.** `preset=oauth2-refresh` (the value is a refresh token; it rotates and is written back) and `preset=oauth2-client` (the value is a client secret) build the standard OAuth 2.0 template from `token_url=`, `client_id=` and `api_host=`, with optional `scope=` (when given it is fixed; without it the agent may pass one) and, for a refresh token whose client has a secret, `client_secret=<entry>`. The agent runs `POST /credentials/token` on the entry and uses `[[credential:derived:<entry>]]` as a Bearer token on `api_host`. Any other template goes in `token=<json>`.

**Writebacks.** A value sealed obtains (a rotated refresh token, a login) is sealed to agentSeal and posted to the attestor, signed by agentSeal over

```
CredentialWriteback.v2:<seal_id>:<name>:<binding>:<boot_id>:<keccak256(ciphertext)>
```

(keccak256, no EIP-191 prefix; the sign socket cannot produce it). The binding names what the value stands for: `value:<value_hash>` for an entry with a value of the owner's, `mcp:<keccak256 of the server URL, client_id, client_secret_entry and scopes>` for a login entry, `browser:<keccak256 of "browser", then each site, sorted, a line each>` for a web login. A writeback stays valid while the entry keeps that binding: the owner can edit its description, hosts, positions, expiry or `allow_reveal` and keep a rotation or a login; a new value or a different login ends it. It is sealed to the owner it was obtained under and opens for no other. The attestor stores it only from the current boot, for an entry with `writeback: true` in the set, and keeps it across new sets while that holds; at boot sealed takes a writeback whose binding matches the definition over the owner's value. A failed writeback is retried in the background; if the container restarts first, that value is lost.

## Signing keys

`use: sign` entries are never written into a request.

| `signer.method` | Parameters | How it is used |
|---|---|---|
| `sigv4` | `access_key_id`, `region`, `service`, `session_token_entry?` | The proxy signs a request carrying `X-Seal-Sign: <name>`, or signs again a request an AWS tool signed with this `access_key_id` and the placeholder as its secret (the entry's hosts only). Pinned against aws-sdk-go's signer. |
| `hmac` | `message` (over `{method}` `{path}` `{query}` `{body}` `{timestamp}` `{header:<name>}`), `header` or `param`, `algorithm` (`sha256`, `sha512`, `sha1`), `encoding` (`hex`, `base64`), `prefix`, `timestamp_header` | The proxy signs a request carrying `X-Seal-Sign: <name>`. |
| `jwt` | `alg` (`RS256`, `ES256`, `HS256`), `kid`, `claims`, `ttl` (≤ 86400) | The placeholder stands for a token minted from the key, in requests and in token requests (e.g. a service account's `jwt-bearer` assertion). A token minted into a request is redacted like a value, and scrubbed until it expires (the last 256). |
| `wallet` | — | `POST /credentials/sign` with the sign socket's three shapes (personal message, EIP-712, transaction); returns the signature. The audit log records what was signed: a transaction's chain, recipient, value and selector; typed data's primary type, domain name, chain and contract; a message's length. A wallet holding the owner's own key is skipped: the agent could sign as its owner. |

## MCP login

A login entry has `mcp.url` and no value of the owner's.

1. The owner starts the login: `POST /_seal/credentials/login {name}` (owner-signed).
2. sealed reads the server's protected resource metadata (RFC 9728, from the 401's `WWW-Authenticate` or the well-known path), then the authorization server's metadata (RFC 8414 or OpenID). It registers itself as a public client (RFC 7591) unless the entry gives a `client_id`, and answers with an authorization link carrying PKCE (S256), the `resource` indicator and a one-time `state`.
3. The owner opens the link and consents. The browser returns to this agent's `<public URL>/_seal/oauth/callback`; the `state` (valid 10 minutes, used once) binds the code to that login. sealed exchanges the code with the verifier only it holds.
4. The entry then serves the access token where the owner allowed it (Bearer on the server's host). Until then `GET /credentials` lists it with `status: awaiting_login`; from then on with `logged_in_at`, the agent's events show `entry_added`, and a `login` request for it is answered. sealed refreshes it a minute before it expires (halfway through a lifetime under two minutes, never sooner than 10 seconds), keeps the rotated refresh token, and writes the login back. A refused refresh token (a refusal answered with status 200 included), or refreshes that keep failing, become a `login` request for the owner.
5. To disconnect, the owner calls `POST /_seal/credentials/disconnect {name}`: when the authorization server's metadata names a `revocation_endpoint`, sealed asks it to revoke the refresh token, then the access token (RFC 7009); either way it forgets them and the entry waits for a login again. If a new set redefines or removes the entry, or the owner changes, while this runs, sealed forgets nothing and answers 409 `changed` with whether the server revoked the tokens it held when the disconnect began. The client then removes the entry. The CLI calls these `cred <agent> connect` and `disconnect`.

The agent configures the MCP server with the header `Authorization: Bearer [[credential:<name>]]`.

A login entry is checked when the set loads as it will be served after the login, and skipped if the proxy could not serve it.

- **Discovery.** Metadata is read over https only. The protected resource metadata's `resource` must name this server (same origin; its path the server's or a whole-segment prefix of it, RFC 9728 §3.3), and authorization server metadata that names another `issuer` is not used (RFC 8414 §3.3). Revocation is used only when its endpoint is on the token endpoint's host.
- **Client secret.** A `client_secret_entry` is read again at each use (the code exchange, each refresh, revocation) and never kept with the login: it must be loaded, unexpired and not a signing key, and when that entry lists hosts the token endpoint's host must be one of them. Once it is not, refreshes stop and the owner gets a `login` request.
- **Callback.** The `state` is checked first. When the authorization server's redirect names its issuer (`iss`, RFC 9207) it must be the server the owner was sent to, and when the server's metadata says it always names it, it must; otherwise the code is not exchanged.
- **Order.** A login completes after a refresh of the same entry already running, so the newer login stands. A disconnect asks only the revocation endpoint kept from the login, finishes asking even if the owner's client gives up, and writes the disconnect back, so a restart does not bring the login back.
- **Scopes.** With no `scopes` in the entry, sealed asks for the ones the server's metadata lists; the owner sees them on the consent screen.

## Web logins

A web login has `browser: {sites}`, `use: browser` and `writeback: true`, and nothing the proxy acts on: no value of the owner's, hosts, positions, template, signer or reveal setting (else it is skipped); a description and an expiry it may have. A site is a lower-case domain name of two labels or more (no scheme, port, path or wildcard) and covers its subdomains; 1 to 8 sites, each once. Its value is the agent's browser's login to those sites, `{"v":1,"type":"browser_login","saved_at","by","state"}`, at most 16 KiB like every value, where `state` is a Playwright storage state holding only `cookies` of the sites and `origins` (their https pages' localStorage). Every writeback rides each `/provision` answer, which sealed reads up to 1 MiB, so a save is refused (413 `too_large`) when the writebacks together, sealed and base64-encoded, would take more than 384 KiB (`writebackBudget`): about 19 logins near the cap. A value is sealed without HTML escaping.

- **Saving.** The browser saves the login with `POST /credentials/browser`: sealed checks the entry, the state and its size, keeps it and writes it back. In the state, each cookie is one the browser sends to a site: its domain a site or a host name under one, or, for a domain cookie (a leading dot), a parent of a site (`.slack.com` for `app.slack.com`; never a public suffix such as `.com`, `.co.uk` or `.github.io`), and its name, value, path and attributes are ones a browser takes back (SameSite=None and `__Secure-` cookies Secure; `__Host-` ones Secure, for their host only, on path `/`); each origin is an https origin under a site; a key the checks read is taken only as the browser's JavaScript spells it (a `Domain` beside `domain` is refused). A save refused (too large, say) leaves the owner's login it names on, to be saved again. A new login is always later than the one it replaces (by a second when both land in the same one), so a renew names exactly the login it renewed. The agent saves its own login this way (it logged in itself, with its own mailbox, say); `by` is `owner` only for the save that ends the owner's login below (a save naming an owner login that is over is refused, 409 `login_over`). sealed takes a save while the owner has the browser (the agent's browser is its own); the browser's own `browser_session_save` waits until the hand-off ends, as its other tools do. The browser also renews a saved login as the site changes it (a rotated token, a renewed session), checking every 5 minutes and before it stops, so that a restart does not bring back what the site replaced: `renew: true` with `base`, the `saved_at` of the login it renews, is no new login: `saved_at` (the login time) and `by` stay and `renewed_at` says it was renewed; it needs that login saved still (409 `no_login`, or `changed` when a newer one took its place), and is counted in the owner's log rather than listed each time. The browser never renews to a state that lacks a cookie or a login item of the saved one (the site logged out): the saved login stays.
- **The owner's login.** `POST /_seal/credentials/login {name}` on a web login sends the browser a `browser_login` event; the browser answers with its standby link (`POST /credentials/browser/handoff`), which sealed takes only as the standby page (`/api/browser-live`) on this agent's public origin, and sealed answers the owner with it as `{authorize_url}` (503 when no browser answers within 20 seconds, or it cannot hand itself over now). The owner gets the whole browser on its standby page, on a tab at the first site, logs in and presses Done; the browser saves the login of the entry's sites and closes the tab. However the owner login ends, the browser undoes what it did to other sites' cookies (an identity provider's go); when it ends without Done (given up, expired, or the entry disconnected meanwhile), every cookie is put back as it was before it, the sites' too. Done and give-up on the page name the hand-off they are for. Or the owner logs in on their own computer: the client opens a browser there and sends its login of the sites to `POST /_seal/credentials/browser {name, value}` (owner-signed), the state sealed to this agent in a credential value's envelope for that entry, so nothing on the way reads it; sealed opens and checks it as a save, keeps it as the owner's (`by: owner`), ends the owner login waiting for the entry and emits `browser_saved`, on which the browser installs it and ends its hand-off as with Done. An owner login waits 30 minutes; the browser reports one that ended without a save (`login_ended`).
- **At boot.** The writeback whose binding matches is the entry's value; a disconnect or a login saved for other sites leaves it waiting for a login. The browser reveals each web login at start and every new browser context starts with them.
- **Disconnect.** `POST /_seal/credentials/disconnect {name}` forgets the login, writes that back and emits `entry_removed`, on which the browser drops the sites' cookies; the session at the site is not ended (`note` says so). The client then removes the entry.
- **Owner change.** On `cleared` the browser ends the hand-off on its standby page, retires the link (the next hand-off makes a new one), forgets its web logins and sandbox-only saves, and closes its browser context: nothing of the previous owner's stays before the new owner resets the agent. It keeps the owner it served (`GET /credentials/owner`); started after the owner changed, it serves no link and keeps no sandbox-only save from before.
- **What it is not.** A web login never reaches the proxy, a template or a client secret, and is not scrubbed from responses: the browser and so the agent hold it. An owner login on the standby page happens in a browser the agent runs, and the agent's browser tools pausing meanwhile is the browser server's own doing: an agent that tries can read what the owner types there. A login on the owner's own computer keeps the password there, and the login reaches only sealed. Give one only for an account the agent may use as the owner would.

## The owner's side

Owner routes on the agent (`/_seal/*`, through `:8080`) take `X-Auth-Message` / `X-Auth-Signature` (EIP-191 by the live on-chain owner), grammar `<tag>:0x<sealId>:<unix seconds>[:<sha256(body)>]:<audience>`. A signed `POST` is taken once: the same message sent again within its freshness window answers 409. Each request records its signer as the owner, so a new owner's first request, a read included, clears the previous owner's state before anything of it is served; a request whose owner lookup was overtaken by a later one naming someone else answers 503.

| Route | Tag | |
|---|---|---|
| `GET` / `POST /_seal/credentials` | `0GSealCredentials` | list loaded entries and the model key in use (`model`) / load a signed set (409 `stale_version` for an older one) |
| `GET /_seal/credentials/pending` | `0GSealCredPending` | requests waiting: sealed's `facts` apart from the agent's `reason` |
| `POST /_seal/credentials/decide` | `0GSealCredDecide` | `{auth_req_id, decision: "once" \| "deny", approval?, signature?}` |
| `GET /_seal/credentials/audit?after=` | `0GSealCredAudit` | what the agent did (fills, token requests, signatures, reveals, logins, writebacks), and which entries a set skipped and why: never values. Oldest first, in three lists of the last 1000 each: proxy uses; wallet signatures; and the rest (the owner's decisions, logins, disconnects, loads, what sealed did itself), so what the agent can cause never pushes the owner's records out. A record that falls out of its list is counted by kind (operation, entries, host, result), never dropped without a trace. What the agent can repeat at will (token requests, refreshes, writebacks, failed signatures, reveals allowed in advance) and the successful uses of what sealed supplies itself (`sealed:` entries, e.g. the framework's inference key) are one record per kind with `count`, `first` and the latest `ts`; each operation and result (the part before a colon) has its own budget of 32 kinds, then further kinds of it are counted by result alone, so flooding one result blurs only that result's later kinds; past 1024 kinds in all, every operation's new kinds are counted by result alone. Hosts and names are cut to a bounded length, control and format characters shown as `?`, and a method other than the standard HTTP ones is recorded as `OTHER`. Kept across stop/start with the owner it belongs to and restored only for that owner; a persisted log a boot cannot read is left as it is and not written over |
| `POST /_seal/credentials/login` | `0GSealCredLogin` | start an MCP login, or the owner's login to a web login in the agent's browser; `{authorize_url}` (for a web login, the browser's standby page) |
| `POST /_seal/credentials/browser` | `0GSealCredBrowser` | the owner's own browser's login to a web login: `{name, value}`, the state sealed to the agent (Web logins); answers the entry as `GET` lists it |
| `POST /_seal/credentials/disconnect` | `0GSealCredDisconnect` | end an MCP login: revoke at the server when it offers that, forget the tokens (a web login: forget the login); `{revoked, note}`, or 409 `{code: "changed", message, revoked, note}` when the entry changed meanwhile |
| `GET /_seal/oauth/callback` | none | the browser's return from a login |

**Approvals.** "Once" is an EIP-712 `Approval(bytes32 sealId,bytes32 bootId,bytes32 authReqId,bytes32 requestDigest,uint64 expiresAt)` signed by the live owner (same domain), bound to this boot, this request and its digest, used once (the SDK gives it 1 hour, never past the request's own expiry). sealed takes a decision only for a request still waiting, so an approval sent again after its use is refused. Requests wait 72 hours and do not survive a restart; the agent asks again. A request to add a credential or log in is answered by doing it. Unanswered means no.

**Attestor routes** (owner messages EIP-191; see `attestor/README.md`):

| Route | Message | |
|---|---|---|
| `GET` / `POST /credentials` | `AgenticID.Credentials.v1:0x<seal>:<ts>:<base version>[:<sha256(body)>]` | read / compare-and-swap write; a write carries over the writebacks of entries it keeps with `writeback: true` |
| `POST /credentials/writeback` | agentSeal signature (above) | from the current boot only |
| `GET /credentials/pending` | `AgenticID.CredentialsPending.v1:<owner>:<ts>` | pending counts of every agent the signer owns |
| `GET` / `POST /credentials/notify` | `AgenticID.CredentialsNotify.v1:<owner>:<ts>[:<sha256(body)>]` | the owner's notification address |

`/provision` hands each boot `{document, owner_epoch}` with its writebacks, ECIES-encrypted to the container. Status reports (`StatusReport.v3`) carry the pending count; when it rises the attestor emails the owner's address (at most once per `ATTESTOR_NOTIFY_COOLDOWN_SECONDS` per agent), naming the agent and the count, never what the agent wrote. An hourly sweep reminds the owner a week before an entry's `expires_at`.

The SDK is `ag.credentials` (`sdk/typescript/src/Credentials.ts`); the CLI is `0g-agentdna cred` (`docs/cli-reference.md`).

## What is outside

- **Responses and committed data.** HTTP responses relayed through `:8080` (registered services, framework routes, event streams, `/hello`'s service list) are scrubbed of every value sealed holds (a header whose name holds one, in any letter case, is dropped), before a serve-proof is computed; a reply to an upgrade request that is not `101` is scrubbed like any other (trailers too), and an accepted WebSocket upgrade is relayed as it is. The framework's note on a compaction (`/_seal/compact`) is scrubbed before the owner or the public log sees it. A value a model streams in pieces is scrubbed where it is read whole (the stored reply, `GET /v1/responses/{id}`), not in the pieces as they stream. What sealed commits on chain is scrubbed the same way (leaf roles, manifest files, files inside directory archives), for every framework; then secrets of a known format that sealed does not hold become `[redacted:<kind>]` in the committed copy, whether or not any credential is held: PEM private key blocks, the token formats the proxy masks in responses (GitHub, GitLab, Slack, Stripe, `sk-` keys, Google, Hugging Face, Notion, npm) and AWS access key ids, JWTs, a 64-hex value next to a word that makes it a key (never a bare hash), and a BIP39 mnemonic (12+ wordlist words that pass the checksum or follow a word naming them). Text only: a file with a NUL byte or invalid UTF-8 is committed as it is. The file on disk keeps what the agent wrote, so a reset restores the stand-in. Drift is judged on the scrubbed content. A value removed from sealed (a set without it, an owner change) is still scrubbed, never filled, until sealed restarts (the last 1024 values of owner and sealed entries, and apart from them the last 1024 of derived entries; at most 32 per name).
- **Tools that ignore the proxy.** A tool that ignores `HTTPS_PROXY` or pins its certificates reaches its host directly with the placeholder and fails; it can use the explicit form, or a revealed value.
- **Tokens from ordinary API calls.** A token an ordinary API call returns (not a token request) reaches the agent as returned, unless it has one of the well-known formats the proxy masks: then the agent gets `[[redacted]]` and cannot use it, and the way to obtain it is a token request.
- **Use is not limited.** Within a key's own permissions the agent may do anything with it, including deriving new keys or signing arbitrary content with a signing entry.
- **Rollback after a reset.** sealed refuses a lower set version across stop/start, but after a reset or a new sandbox it trusts the attestor to serve the latest set. Revoke a removed key at its provider too.
- **The ownership epoch comes from the attestor.** The owner's client signs a set for the epoch the attestor reports, and sealed takes a pushed set without checking its epoch. A made-up later epoch, once signed and loaded, makes the honest sets read as older: on the agent until a reset, on the owner's machine until its record is removed.
- **Other channels.** Non-HTTP protocols need a revealed value; a web login's state is the agent's browser's (above); response redaction is best effort.
- **What the agent was given goes with it.** A value the previous owner revealed to the agent, and whatever the agent wrote into its memory or files, can be in the agent state committed on chain, which a transfer hands to the new owner with the agent.
- **The framework's own traffic.** `HTTPS_PROXY` is in the framework's environment too. A host no entry names is tunnelled untouched, but the proxy refuses private-network addresses, so a framework whose HTTP client follows `HTTPS_PROXY` cannot reach a model (or anything else) on a private address over HTTPS. 0g-harness's Node clients follow it (`NODE_USE_ENV_PROXY`); its model and web search calls go to sealed's inference route at `http://127.0.0.1`, which stays direct. A WebSocket or a long event stream through the proxy is closed after 10 minutes without traffic in either direction.
