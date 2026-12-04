# Framework migration: openclaw, hermes and prime-agent to 0g-harness

[中文](framework-migration.zh.md)

Every agent runs on 0g-harness. openclaw, hermes and prime-agent are retired: no deploy, reset or start creates a container of theirs. An agent minted on one of them keeps its identity and its data; at its first boot on the 0g-harness image, sealed converts its iData into 0g-harness's roles, and its first commit records it as a 0g-harness agent.

## When an agent is converted

At the next create of its sandbox: a reset, a first start, or a retry. Every create signs the 0g-harness image (SDK, CLI and web console alike), and `/reset` and `/start` record `0g-harness` on the agent's deployment row. A start that resumes a stopped container runs the image that container has, so an agent still on its old container keeps running there until it is reset. The release notice names the old images and the date by which owners reset their agents; after that date the old images are delisted, and `/provision` refuses them ("the image was retired; reset required").

## What goes where

sealed restores the roles 0g-harness shares by name as they are (`framework`, `APPEND_SYSTEM.md`, `skills/`) and converts the rest (`sealed/internal/framework/harness/legacy`):

| Old role and file | In 0g-harness |
|---|---|
| openclaw `workspace/SOUL.md`, hermes `SOUL.md` | the persona, `APPEND_SYSTEM.md` |
| openclaw `workspace/MEMORY.md`, `USER.md`, `DREAMS.md`; hermes `memories/*.md`; prime-agent `harness_state.json` | one memory each in `memory/` (`legacy-<framework>-<name>.md`, listed in `MEMORY.md`); `USER.md` is a `user` memory, the others `reference` |
| openclaw `workspace/skills/<name>/`; hermes `skills/<category>/<name>/`, also below a subcategory (`mlops/inference/vllm/`) (hermes keeps its skills in category folders, 0g-harness takes a skill only at `skills/<name>/`) | `skills/<name>/`, unchanged; the category folder leaves `skills/` |
| prime-agent `APPEND_SYSTEM.md` and `skills/`, hermes `skills/<name>/` | restored unchanged (same role) |
| every other file of those roles (openclaw `AGENTS.md`, `TOOLS.md`, `IDENTITY.md`, its canvas, ...), the rest of a hermes category folder (its `DESCRIPTION.md`, a skill whose name `skills/` has already), a skill 0g-harness does not carry (a dotted name), and any role the converter does not know | `skills/legacy-<framework>/`, unchanged, under the paths they had, with a `SKILL.md` that lists them |

A converted memory carries no `trusted_by`: the harness counts it as the current owner's and stamps it. One more memory, `legacy-<framework>.md`, tells the agent where its earlier persona, memory, skills and files are now.

Not converted: the mint seed (`persona`) and the old config roles (`openclaw.json`, `config.yaml`, `models.json`, `settings.yaml`). They carry settings, not the agent's data; 0g-harness's own `HandleLegacy` takes the seed as for any agent, and the owner's settings document carries the model. The conversation is not iData: it stays on the old container's disk and does not move.

## When a conversion fails

The converter reads every role and entry before it writes anything. A role or entry that cannot be downloaded or decrypted, or a result over a size limit (a memory over the 64 MiB tracked-file limit, a legacy skill over the archive limit of one skill entry), fails the boot. Nothing is committed, so the chain keeps the old roles as they are, and the next boot tries again. A download failure is transient (the loader retries the boot).

## The rest of the platform

- attestor: `ATTESTOR_FRAMEWORKS` lists `0g-harness` alone, which is also the default; a retired name there is a startup error. An operator's create of an agent recorded on a retired framework names 0g-harness's image (`shared/src/retired_frameworks.rs`).
- SDK: `defaultIData` binds 0g-harness and a deploy refuses an iData bound to another framework; every create signs 0g-harness's image and the `framework` arguments are gone.
- CLI: the deploy wizard and `reset` ask no framework; a reset of an agent on a retired framework says it moves the agent to 0g-harness.

## Removal

Once no agent on any chain is bound to a retired framework, delete `sealed/internal/framework/harness/legacy`, `sealed/legacy_migration.go`, `attestor/crates/shared/src/retired_frameworks.rs` and every `LEGACY(framework-migration)` mark (`git grep -n 'LEGACY(framework-migration)'`). The converted data lives in 0g-harness's own roles and stays.
