# Attestor: an agent's storage paid with a card from a 0G account

An agent's files can be paid by a **card**: a monthly sponsorship somebody's 0G account gives to the agent's own storage organisation. Any account may give one — the owner's, a company's; the organisation is the agent's for good, whoever pays. Whoever gave a card reads nothing of the agent and deletes nothing; in their account they see only which card is for which agent.

The card's **amount a month** (default 1 USD, `ATTESTOR_STORAGE_CARD_MICROS`) is what the agent may *use*: once it is spent this month nothing new is written or read, but what is stored goes on costing until 30 days after the card has ended. The amount also caps what the agent may *hold*: `max_bytes`, what the amount pays for a whole month (20 GiB for 1 USD at 50,000 micro-USD a GiB).

Storage from 0G accounts is on only when the attestor has the settings `ATTESTOR_ACCOUNT_URL`, `ATTESTOR_ACCOUNT_SIGNIN_DOMAIN`, `ATTESTOR_STORAGE_V2_RELAYER` and `ATTESTOR_STORAGE_V2_PAYOUTS` (all four or none). `GET /config` says they are on as `"storage": {"relayer","chain_id","account_url","signin_domain","card_micros","confirm_url":null,"deploy_awaits_card":true}`.

**A new agent's card.** A container learns at its boot where the agent's data goes. A deploy with `await_storage_card: true` says that the card follows: the container is created with the mint, and its first `/provision` waits until the card is in force (its key made), 20 seconds from the start of the deploy's job at most. Then it boots without: that run keeps the data as before, and the data moves at the next start.

## The owner's routes

All three are headers like `/settings`: `X-Auth-Message` and `X-Auth-Signature`, EIP-191, within 300 seconds of the attestor clock. The message is
`AgenticID.Storage.v1:0x<sealId>:<unix seconds>:<what>`
where `<what>` is `read`, `open` or `accept-<id of the offer>`. A captured request does what it did and nothing else: a message for another seal id, another route or another offer is `400` before anybody is asked. The signer must be the agent's owner on chain (before the mint, the owner the deployment row records), or the key of a record of theirs that lists `settings` for this agent: a login, or an application's (kind `operator`, [docs/delegations.md](../../docs/delegations.md)). Each answer is the **StorageView** as JSON:

```
{"account": "<id>|null", "state", "cap_micros", "used_micros", "held_bytes", "max_bytes",
 "paid_until", "kept_until", "offers": [{"id","sponsor_id","cap_micros","expires_at"}], "needed": bool}
```

| Route | What it does |
|---|---|
| `GET /storage/account?seal_id=0x…` | How the agent's storage stands. |
| `POST /storage/account` `{"seal_id"}` | Makes the storage account when there is none, and answers as the read. |
| `POST /storage/account/accept` `{"seal_id","sponsorship":"<id of the offer>"}` | Takes that offer. A live card of the owner's may be replaced with their wallet's own signature only; under a record the answer is `403 wallet_signature_needed`. |

`used_micros` (this UTC month, whoever paid) can be `null` when it could not be read in time; the answer still comes. `needed` says the agent's data is on this storage already: without a card of its present owner it cannot start.

`GET /deployments` gives each agent the short form `"storage": {"state","cap_micros","ends_at"}`, and `null` for an agent without a storage account. A clone of an agent on this storage is on it from the start: its list entry is `null` until its owner opens the account, while its own `StorageView` says `needed` at once.

## The states

| `state` | Meaning |
|---|---|
| `none` | No card and no offer. |
| `waiting` | Somebody offers a card; the owner has not taken it. |
| `active` | A card of the present owner pays. |
| `other` | A former owner's card pays. It starts nothing. |
| `ending` | Its giver ended it, or has no money left (`paid_until`): nothing can be read or written until they pay again. |
| `unpaid` | Nobody pays (`kept_until`): from then on the storage service may erase. |

An owner confirms a card at the 0G account service itself (`account_url`, signing in at `signin_domain`), or a client signs in and offers with the wallet. There is no page yet on which a giver confirms a card, so `confirm_url` in `/config` is null; until there is one, only a Node client does it without a question in between: sign in, offer, `accept` here, forget the session. The giver ends or changes a card at their own account; there is no route for it here.

The operator's 0G account pays for nobody's storage, also when a card is over. An application that covers for its users does it with a card of its own, which it offers and takes for the owner under such a record: in every state but `active`. That card counts as one the owner brought, and the owner may replace it. The dates to go by are `paid_until` and `kept_until`.

## What changes for a start

For an agent whose data is on this storage (`needed`), every create and start asks for a **live card its present owner brought**, whatever way the sandbox is paid and whoever pays for it: the operator's card is no answer to that. The check runs inside `POST /start`, `POST /reset` and a `POST /retry` that makes a sandbox, beside the payer's own check, and a refusal leaves no job and no framework written. A key that the storage service does not serve is asked again for up to 3 seconds before the start is refused: a card taken, an amount raised or money paid in shows there a moment later. A clone that has not saved yet reads from the account of the agent it was cloned from, so a new container asks about that one too; a container that is there already has the files on its disk and is asked about the agent's own account only. The keys it reads other accounts with are made at the start; one that is missing or has ended by the time it boots is made at the boot, while the present owner's own card is live. Whether an agent's data is on this storage its newest list of files says; when that cannot be read within 5 seconds, the answer is `503 storage_unavailable` for every agent. Deploy, clone, stop and a retry that only resumes ask nothing. On the deposit way `sandbox` billing is unchanged.

The attestor speaks HTTP/2 to the account service and to the storage's relayer over one connection each, and asks both for `/healthz` every 30 seconds. So the connections stay open, and the questions of a start wait for no new one. A connection that went silent is replaced within 10 seconds.

## The operator's route

`POST /storage/notices` binds, once for a network, the e-mail address without which the storage service takes no upload. Body as `/admin/inference/providers`: `{"document","signature"}`, the document `{"schema":1,"chain_id","agentic_id_addr","tapp_registry_addr","attestor_app_id","expires_at","address","code"?}` (at most 2 KiB, no unknown fields), signed by the attestor tapp app's owner over
`AgentDNA.StorageNotices.v1:<sha256 of the document, hex>`, expiring within 300 seconds. An address has one `@`, no space or control character and at most 254 characters; a `code` is 4 to 12 digits. Without `code`: `202 {"ok":true}`, a sign-in code is mailed. With it: `204`, the address is bound. The address is never stored, logged or answered.

## Every error, and what the user can do

Beside `error` the body carries what a client can act on. The message is a sentence for the owner.

| Status, code | Meaning | What to do |
|---|---|---|
| `402 storage_card_missing` (`state`) | The present owner has brought no card the account service knows of, or it is not live | the owner opens or takes a card; `state` says how things stand |
| `402 storage_refused` (`reason`, `resets_at`, `whose`) | The storage service does not serve a key this agent needs: the month's amount is spent (`sponsor_cap`), the giver's account is empty or closed (`no_funds`, `account_budget`, `closed`), or nobody pays any more (`sponsor_ending`) | whoever gave the card pays at their 0G account (`whose`: `own`, or the seal id of the agent it was cloned from) |
| the same with `reason` `principal_budget` | This agent has read as much this month as it may from the agent it was cloned from | nothing but wait: it begins anew on the 1st (`resets_at`) |
| `403 wallet_signature_needed` | A live card of the owner's pays for this agent already | replacing it takes the owner's wallet signature, not a record |
| `404 no_such_offer` | Nobody offers this agent such a card | ask the giver to offer again |
| `409 card_refused` (`reason`, `storage`) | The account service would not take the offer | see `reason`; `storage` is the view as things stand now |
| `409 notices_refused` (`reason`) | The account service did not take the address or the code | the code is 4 to 12 digits from the mail it just sent |
| `409 storage_busy` | Another request about this agent's storage is under way | try again in a moment |
| `503 storage_not_ready` | The operator has not bound the notices address yet | the operator runs the two steps of `POST /storage/notices` |
| `503 storage_unavailable` | Not at the moment; the message says what is missing: an answer of the account service or of the key maker, the agent's list of files, its owner, or storage from 0G accounts is switched off here | try again later |
| the same, "the keys to this agent's storage are not ready" | A boot or a merge found no key made for the present owner | start the agent again |
| the same, "a key to this agent's storage does not work" | The key is not known to the storage service, was revoked, or is not the one our records say | AgentDNA repairs it; an error is in the attestor's log |
| `404 storage_off` | This attestor has no storage from 0G accounts | nothing; the agent stores as before |

Whoever gave a card sees the results of `sponsor_cap` and the like in their own account first; the attestor's answers are for the agent's owner. `email_required` and anything `key_…` mean AgentDNA has to repair something: an error is in the attestor's log.
