# Attestor: an agent's storage paid with a card from a 0G account

An agent's files can be paid by a **card**: a monthly sponsorship somebody's 0G account gives to the agent's own storage organisation. Any account may give one — the owner's, a company's; the organisation is the agent's for good, whoever pays. Whoever gave a card reads nothing of the agent and deletes nothing; in their account they see only which card is for which agent.

The card's **amount a month** (default 1 USD, `ATTESTOR_STORAGE_CARD_MICROS`) is what the agent may *use*: once it is spent this month nothing new is written or read, but what is stored goes on costing until 30 days after the card has ended. The amount also caps what the agent may *hold*: `max_bytes`, what the amount pays for a whole month (20 GiB for 1 USD at 50,000 micro-USD a GiB).

Storage from 0G accounts is on only when the attestor has the settings `ATTESTOR_ACCOUNT_URL`, `ATTESTOR_ACCOUNT_SIGNIN_DOMAIN`, `ATTESTOR_STORAGE_V2_RELAYER` and `ATTESTOR_STORAGE_V2_PAYOUTS` (all four or none). `GET /config` says they are on as `"storage": {"relayer","chain_id","account_url","signin_domain","card_micros","confirm_url":null}`.

## The owner's routes

All three are headers like `/settings`: `X-Auth-Message` and `X-Auth-Signature`, EIP-191, within 300 seconds of the attestor clock. The message is
`AgenticID.Storage.v1:0x<sealId>:<unix seconds>:<what>`
where `<what>` is `read`, `open` or `accept-<id of the offer>`. A captured request does what it did and nothing else: a message for another seal id, another route or another offer is `400` before anybody is asked. The signer must be the agent's owner on chain (before the mint, the owner the deployment row records), or a login whose record lists `settings`. Each answer is the **StorageView** as JSON:

```
{"account": "<id>|null", "state", "cap_micros", "used_micros", "held_bytes", "max_bytes",
 "paid_until", "kept_until", "offers": [{"id","sponsor_id","cap_micros","expires_at"}], "needed": bool}
```

| Route | What it does |
|---|---|
| `GET /storage/account?seal_id=0x…` | How the agent's storage stands. |
| `POST /storage/account` `{"seal_id"}` | Makes the storage account when there is none, and answers as the read. |
| `POST /storage/account/accept` `{"seal_id","sponsorship":"<id of the offer>"}` | Takes that offer. A live card of the owner's may be replaced with their wallet's own signature only; a login gets `403 wallet_signature_needed`. |

`used_micros` (this UTC month, whoever paid) can be `null` when it could not be read in time; the answer still comes. `needed` says the agent's data is on this storage already: without a card of its present owner it cannot start.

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

## What changes for a start

For an agent whose data is on this storage (`needed`), every create and start asks for a **live card its present owner brought**, whatever way the sandbox is paid and whoever pays for it: the operator's card is no answer to that. The check runs inside `POST /start`, `POST /reset` and a `POST /retry` that makes a sandbox, beside the payer's own check, and a refusal leaves no job and no framework written. A key that the storage service does not serve is asked again for up to 3 seconds before the start is refused: a card taken, an amount raised or money paid in shows there a moment later. Whether an agent's data is on this storage its newest list of files says; when that cannot be read within 5 seconds, the answer is `503 storage_unavailable` for every agent. Deploy, clone, stop and a retry that only resumes ask nothing. On the deposit way `sandbox` billing is unchanged.

## The operator's route

`POST /storage/notices` binds, once for a network, the e-mail address without which the storage service takes no upload. Body as `/admin/inference/providers`: `{"document","signature"}`, the document `{"schema":1,"chain_id","agentic_id_addr","tapp_registry_addr","attestor_app_id","expires_at","address","code"?}` (at most 2 KiB, no unknown fields), signed by the attestor tapp app's owner over
`AgentDNA.StorageNotices.v1:<sha256 of the document, hex>`, expiring within 300 seconds. An address has one `@`, no space or control character and at most 254 characters; a `code` is 4 to 12 digits. Without `code`: `202 {"ok":true}`, a sign-in code is mailed. With it: `204`, the address is bound. The address is never stored, logged or answered.

## Every error, and what the user can do

Beside `error` the body carries what a client can act on. The message is a sentence for the owner.

| Status, code | Meaning | What to do |
|---|---|---|
| `402 storage_card_missing` (`state`) | The present owner has brought no card the account service knows of, or it is not live | the owner opens or takes a card; `state` says how things stand |
| `402 storage_refused` (`reason`, `resets_at`, `whose`) | The storage service does not serve a key this agent needs: the month's amount is spent, the giver's account is empty or short of 7 days (`no_funds`, `runway`, `sponsor_cap`, `principal_budget`), or nobody pays any more (`sponsor_ending`) | whoever gave the card pays at their 0G account (`whose`: `own` or the seal id of the agent it reads from) |
| `403 wallet_signature_needed` | A live card of the owner's pays for this agent already | replacing it takes the owner's wallet signature, not a login |
| `404 no_such_offer` | Nobody offers this agent such a card | ask the giver to offer again |
| `409 card_refused` (`reason`, `storage`) | The account service would not take the offer | see `reason`; `storage` is the view as things stand now |
| `409 notices_refused` (`reason`) | The account service did not take the address or the code | the code is 4 to 12 digits from the mail it just sent |
| `409 storage_busy` | Another request about this agent's storage is under way | try again in a moment |
| `503 storage_not_ready` | The operator has not bound the notices address yet | the operator runs the two steps of `POST /storage/notices` |
| `503 storage_unavailable` | Not at the moment (the account service did not answer, a guest key could not be made, or the agent's list of files could not be read) | try again later |
| `404 storage_off` | This attestor has no storage from 0G accounts | nothing; the agent stores as before |

Whoever gave a card sees the results of `sponsor_cap` and the like in their own account first; the attestor's answers are for the agent's owner. `email_required` and anything `key_…` mean AgentDNA has to repair something: an error is in the attestor's log.
