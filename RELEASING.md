# Releasing

How a version goes from `dev` to testnet and mainnet. Each step names the
document that holds its details; this page is the order. Testnet goes first,
mainnet after it.

中文：[RELEASING.zh.md](RELEASING.zh.md)。

## 1. Ready on dev

- Everything the version ships is merged into `dev` and was tested live on
  dev's default image: agents reset onto the attestor's default snapshot,
  not onto per-agent test snapshots. That image is the one the release
  ships (§3).

## 2. The release pull request (into `dev`)

- **Version number.** Set it in every place that carries it:
  - `sdk/typescript/package.json` and `package-lock.json`;
  - `SDK_VERSION` in `sdk/typescript/src/constants.ts`;
  - `sdk/typescript/compat/legacy/package.json` (its version and its exact
    `@0gfoundation/0g-agentdna` dependency);
  - the workspace version in `attestor/Cargo.toml` and `attestor/Cargo.lock`.
- **Release notes.** Write the version's section of
  [`CHANGELOG.md`](CHANGELOG.md) and drop `(unreleased)` from its heading. Its
  first line is the one-line summary owners see in the CLI.
- **Dates and images per environment.** In `releases/testnet.json` and
  `releases/mainnet.json`, give the version:
  - `published_at`: at or after the moment its images become that
    environment's default;
  - `migrate`: the images it replaces, each with its framework and `until`,
    the end of its transition period. That is at least 14 days on testnet and
    30 on mainnet.

  See the attestor README, [Announcing a release](attestor/README.md#announcing-a-release).
- **Contracts, when the version changes them.** Bump each changed
  implementation's `VERSION` per
  [`contracts/UPGRADING.md`](contracts/UPGRADING.md) §1.
- **Promotion.**
  1. Once merged, `dev` goes to `main` in one squashed pull request titled
     `release: AgentDNA <version> — …`.
  2. Tag `main` with `v<version>`.
  3. Merge `main` back into `dev`.

## 3. Images and the tag

- **Image.** The release ships the image (`sealed/images/harness/Dockerfile`)
  that was tested live on dev as dev's default (§1); it is not rebuilt. The tag `v<version>` marks the code.
- **The ready image.** Every release makes one: the image above by its digest,
  with the release's sealed program and harness package already in it, so that a
  new sandbox downloads and unpacks nothing
  (`sealed/images/harness/ready.Dockerfile`; [`sealed/LAYERS.md`](sealed/LAYERS.md) §3).
  Build it once both are on the `artifacts` release:

  ```
  cd sealed && docker build -f images/harness/ready.Dockerfile \
    --build-arg BASE=<image>@sha256:<digest> \
    --build-arg SEALED=<sha256> --build-arg HARNESS=<sha256> -t <name> .
  ```

  It is the image that is listed, imported and made the default in §4, and the
  one tested on dev. An agent made from an earlier one needs no reset: it moves to
  listed versions in place, and gains the shared files with its next reset. So
  `migrate` (§2) names an image only when what is below them changes.
- **Attestor image.** Build it from a clean checkout of `v<version>` and push
  it to the registry. It carries the version: `/config` reports it as
  `attestor_version`.
- **Packages.** The sealed program and the harness package that run on the
  shipped image are assets of the `artifacts` release, each named by its
  sha256 (see [`sealed/LAYERS.md`](sealed/LAYERS.md), "Download"). They are
  published when the image is built; the harness package comes from the image
  build's `harness-package` stage, as the Dockerfile's header says.
- **Records.** In the deployment records, map the image digest to the commit
  it was built from, with its sealed and harness hashes, and note
  the attestor image digest built from the tag.

## 4. Each environment (testnet, then mainnet)

1. **Contracts**, when the version changes them: schedule and execute the
   beacon upgrades through the environment's Timelock
   (`contracts/UPGRADING.md` §2). Mainnet's delay is one day, so schedule
   ahead. Record the new addresses in `contracts/DEPLOYMENT.md` §6.
2. **Trust.** List the new image, sealed and harness hashes on the
   TrustRegistry through the Timelock (`contracts/script/TrustRegistryCalls.s.sol`;
   [`contracts/README.md`](contracts/README.md)), before the images become the
   default. A hash that is already listed makes `list` revert, so batch only
   the new ones.
3. **Snapshot.** Import the release's ready image (§3) as the
   environment's sandbox snapshot named `agentdna-base-<first 8 hex digits of
   the image digest>` (image `09cf0b57…` → `agentdna-base-09cf0b57`).
4. **Attestor.**
   - Deploy the new attestor image.
   - Point `ATTESTOR_SANDBOX_SNAPSHOT` at the snapshot of step 3
     and leave `ATTESTOR_FRAMEWORKS` unset (remove the line if the `.env` has
     one): `0g-harness` then runs on `ATTESTOR_SANDBOX_SNAPSHOT`.
   - Generate the release file and put it on the host:

     ```
     node attestor/scripts/release-entry.mjs --changelog CHANGELOG.md \
       --params releases/<testnet|mainnet>.json --min-days <14|30> \
       --out <deployment dir>/releases/releases.json
     ```

     The compose file mounts `./releases`; set `ATTESTOR_RELEASES_FILE`.
   - Set `ATTESTOR_CLI_LATEST` and an `ATTESTOR_CLI_NOTES` line that names the
     end of the transition period and the reset: a CLI from before release
     notices shows only that line.
   - Restart the attestor. Nobody has to acknowledge the new version. A CLI or
     SDK without `deposit_ack_app_ids` support still asks its own user to.
5. **CLI.** Publish `@0gfoundation/0g-agentdna` and its compatibility package
   in the [release order](sdk/typescript/MIGRATION.md#release-order). Use the
   `next` dist-tag while another network still runs the previous version,
   and move `latest` once every network runs this one. `0g-agentdna update`
   installs the version `ATTESTOR_CLI_LATEST` names once it is on npm,
   whatever its dist-tag, or npm `latest` when that is newer; a CLI before
   0.6.1 installs `latest` instead (attestor README,
   [Announcing a release](attestor/README.md#announcing-a-release)).
6. **Smoke test.** Reset one agent onto the default (no snapshot named). Then run `attestor/scripts/verify-agent.sh`, check
   `/hello` (it names the listed hashes), and chat once.

## 5. Transition period

- Agents on the replaced images keep running.
- Owners are told in three places:
  - **the CLI**: a notice when they open it (weekly, then daily in the last
    7 days), and `0g-agentdna releases`;
  - **the owner listing**: `migrate` on each agent to move;
  - **email**: where `ATTESTOR_NOTIFY_*` is set, one when the release is out
    and one in the last 7 days.

## 6. After `until`

- The guardian delists the replaced image hashes, which takes effect at once
  (`contracts/README.md`). An agent still on one keeps running until its
  container next boots; that boot is refused until the agent is reset.
- **Urgent releases.** An entry marked `urgent` (a security fix) may be
  delisted before `until`. Send owners a separate notice when it is.
- Remove the old snapshots once no agent runs on them.
