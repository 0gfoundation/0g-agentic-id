# Framework migration: openclaw, hermes and prime-agent to 0g-harness

[中文](framework-migration.zh.md)

Every agent runs on 0g-harness. openclaw, hermes and prime-agent are retired: no deploy, reset or start creates a container of theirs. An agent minted on one of them keeps its identity and its data; at its first boot on the 0g-harness image, sealed converts its iData into 0g-harness's roles. sealed carries the 0g-harness adapter alone, and this repository builds no image of the retired frameworks.

## When an agent is converted

At the next create of its sandbox: a reset, a first start, or a retry. Every create signs the 0g-harness image (SDK, CLI and web console alike), and `/reset`, `/start` and a `/retry` that creates a fresh container record `0g-harness` on the agent's deployment row. From an attestor before 0.6.0, which still offers the retired frameworks and serves a sealed that cannot convert, the SDK and CLI create the agent on its own framework's image, as before (`createTarget`). A start that resumes a stopped container runs the image that container has, so an agent still on its old container keeps running there until it is reset. The release notice names the old images and the date by which owners reset their agents; after that date the old images are delisted, and `/provision` refuses them ("the image was retired; reset required").

## What goes where

The agent's `framework` role names the framework its data comes from; sealed reads it (`sealed/legacy_migration.go`), restores the roles 0g-harness shares by name as they are (`APPEND_SYSTEM.md`, `skills/`) and converts the rest (`sealed/internal/framework/harness/legacy`):

| Old role and file | In 0g-harness |
|---|---|
| openclaw `workspace/SOUL.md`, hermes `SOUL.md` | the persona, `APPEND_SYSTEM.md` |
| openclaw `workspace/MEMORY.md`, `USER.md`, `DREAMS.md`; hermes `memories/*.md`; prime-agent `harness_state.json` | one memory each in `memory/` (`legacy-<framework>-<name>.md`, listed in `MEMORY.md`); `USER.md` is a `user` memory, the others `reference` |
| openclaw `workspace/skills/<name>/`; hermes `skills/<category>/<name>/`, also below a subcategory (`mlops/inference/vllm/`) (hermes keeps its skills in category folders, 0g-harness takes a skill only at `skills/<name>/`) | `skills/<name>/`, unchanged; the category folder leaves `skills/` |
| prime-agent `APPEND_SYSTEM.md` and `skills/`, hermes `skills/<name>/` | restored unchanged (same role) |
| every other file of those roles (openclaw `AGENTS.md`, `TOOLS.md`, `IDENTITY.md`, its canvas, ...), the rest of a hermes category folder (its `DESCRIPTION.md`, a skill whose name `skills/` has already), a skill 0g-harness does not carry (a dotted name), and any role the converter does not know | `skills/legacy-<framework>/`, unchanged, under the paths they had, with a `SKILL.md` that lists them |

A converted memory carries no `trusted_by`: the harness counts it as the current owner's and stamps it. One more memory, `legacy-<framework>.md`, tells the agent where its earlier persona, memory, skills and files are now.

Not converted: the `framework` role, the mint seed (`persona`) and the old config roles (`openclaw.json`, `config.yaml`, `models.json`, `settings.yaml`). They carry settings, not the agent's data; 0g-harness's own `HandleLegacy` takes the seed as for any agent, and the owner's settings document carries the model. The conversion's first commit leaves the seed and the config roles out and writes the `framework` role naming 0g-harness (below). The conversation is not iData: it stays on the old container's disk and does not move.

## The `framework` role

Every agent keeps a `framework` role naming 0g-harness (`sealed/internal/framework/harness/binding.go`). This sealed runs 0g-harness alone and does not select by it; a sealed before 0.6.0 picks the adapter from it and takes an agent without one for openclaw, which its 0g-harness image does not carry. So the role is what lets an agent boot on an older sealed: an owner's version pick, or 0.6.0 delisted. The SDK mints `{"name":"0g-harness","schema_version":1}`; sealed keeps a role naming 0g-harness as the chain has it, and writes the binding at the agent's next commit when the role names `dsh` (0g-harness's old name) or a retired framework, or is absent. The uploader keeps it even when it equals the adapter's default.

A role naming any other framework, or one that does not parse, stops the boot: 0g-harness cannot read that agent's data. An agent with no `framework` role whose iData holds roles only one retired framework has (openclaw's `workspace/`, `workspace/skills/`, `workspace/canvas/`, `openclaw.json`; hermes's `SOUL.md`, `memories/`, `config.yaml`; prime-agent's `harness_state.json`, `models.json`) is converted as that framework; roles of two of them stop the boot (`legacy.FrameworkOf`).

## When a conversion fails

The converter reads every role and entry before it writes anything. A role or entry that cannot be downloaded or decrypted, or a result over a size limit (a memory over the 64 MiB tracked-file limit, a legacy skill over the archive limit of one skill entry), fails the boot. Nothing is committed, so the chain keeps the old roles as they are, and the next boot tries again. A download failure is transient (the loader retries the boot).

Until the conversion's first commit lands (the seal wallet short of gas, say), the chain keeps the old roles. A restart of the same container then keeps its disk, the conversion and what the agent changed since, instead of converting again: a successful conversion leaves a record on the container's own disk (`converted.json`: seal id, owner, framework, the chain entries it read), and a boot under the same owner from the same entries keeps the disk. A reset (a new container), another owner or changed entries convert again.

## The rest of the platform

- attestor: `ATTESTOR_FRAMEWORKS` lists `0g-harness` alone, which is also the default; a retired name there is a startup error. A deploy's iData needs no `framework` role; one that names a framework the attestor does not serve is refused. An operator's create of an agent recorded on a retired framework names 0g-harness's image (`shared/src/retired_frameworks.rs`), and a `/retry` that creates a fresh container for one records `0g-harness`.
- SDK: `defaultIData` is the `framework` binding naming 0g-harness and the `persona` seed (an attestor before 0.6.0, which requires the binding, takes it too), and a deploy refuses an iData whose `framework` role names another framework. Every create signs 0g-harness's image, except one from an attestor before 0.6.0 of an agent recorded on a framework it still offers (`createTarget`); the `framework` arguments are gone.
- CLI: the deploy wizard and `reset` ask no framework, and the listings show none; a reset of an agent on a retired framework says it moves the agent to 0g-harness (not from an attestor before 0.6.0, where the agent keeps its framework).

## Removal

Once no agent on any chain is bound to a retired framework, delete `sealed/internal/framework/harness/legacy`, `sealed/legacy_migration.go` and its test, `attestor/crates/shared/src/retired_frameworks.rs` and every `LEGACY(framework-migration)` mark (`git grep -n 'LEGACY(framework-migration)'`), which includes the SDK's and the attestor's checks of an iData's `framework` role and the SDK's and CLI's branches for agents still on an old container and for attestors before 0.6.0. The converted data lives in 0g-harness's own roles and stays. The `framework` binding naming 0g-harness stays as long as a sealed before 0.6.0 is listed on any chain.
