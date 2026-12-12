/**
 * @file settings.ts
 * @description `0g-agentdna settings <agent> [key=value …]` — show or change
 * the agent's configuration document (which model it thinks with, and how
 * hard).
 *
 * BOTH DIRECTIONS ARE OWNER-SIGNED, against the LIVE on-chain owner: the
 * document is the owner's — it can name a private endpoint or a paid model —
 * so reading it needs AGENTIC_PRIVATE_KEY exactly as writing it does.
 *
 * The write is a whole document — assignments merge onto whatever is stored,
 * so `settings 286 model=x` changes the model and leaves everything else
 * alone — and it is a compare-and-swap against the version just read, so a
 * concurrent edit by another client is refused rather than silently lost.
 * Before signing, model advisories use the selected provider's catalog.
 * Native providers without a catalog accept manual model IDs. Provider
 * changes require a matching local key and runtime capability, then wait
 * for reset to deliver that key rather than pushing the old credential.
 */

import type { Hash } from 'viem';
import type { AgenticID } from '../../AgenticID';
import { buildClient } from '../sdk';
import { containerUrl } from '../containerUrl';
import { CliError, cmdStep, setAgentAtHand, shellStep } from '../errors';
import { explainError } from '../plain';
import { emitOk, note, print } from '../envelope';
import { parseAgentRef, type AgentRef } from '../ref';
import {
  VERSION_KEYS, applyAssignments, fillSubagentModels, assertModelFitsFramework, touchesModel, assertModelPresent, assertSubagentDefaultOffered, assertOthersFitFramework, assertVersionsFitFramework,
  isHarnessFramework, renderListedVersions, renderSettings, renderVersionsLine, settingsArgs,
} from '../settings';
import { SettingsConflictError } from '../../Settings';
import type { CommandContext } from '../types';
import { changesProvider } from '../../Providers';
import { configuredInferenceKey, requireConfiguredInferenceKey, requiresProviderReset } from '../inference';
import { commandKeyPrompt, ensureModelKey, readSecret } from '../credentials';

const ZERO_HASH = `0x${'0'.repeat(64)}` as Hash;

/** agentId | sealId | unique sealId prefix → the sealId the attestor keys on. */
export async function resolveSealId(ag: AgenticID, ref: AgentRef, raw: string): Promise<Hash> {
  if (ref.kind === 'sealId') return ref.sealId;
  if (ref.kind === 'sealPrefix') {
    const hits = (await ag.agent.listDeployments()).filter((r) =>
      r.sealId?.toLowerCase().startsWith(ref.prefix),
    );
    if (hits.length !== 1) {
      throw new CliError(
        hits.length ? 'BAD_AGENT_REF' : 'AGENT_NOT_FOUND',
        hits.length
          ? `"${raw}" matches ${hits.length} agents — add more hex chars`
          : `agent ${raw} does not exist on this attestor`,
        { remedy: `${cmdStep('list')} shows the agents here` },
      );
    }
    return hits[0].sealId;
  }
  const seal = await ag.agent.getSealId(ref.agentId).catch(() => ZERO_HASH);
  if (seal === ZERO_HASH) {
    throw new CliError('AGENT_NOT_FOUND', `agent ${ref.agentId} has no sealId on chain`, {
      remedy: `${cmdStep('list')} shows the agents here`,
    });
  }
  return seal;
}

export async function run(ctx: CommandContext): Promise<void> {
  const raw = ctx.positionals[0];
  const ref = parseAgentRef(raw);
  setAgentAtHand(raw ?? null);
  // Grammar errors are usage errors — raise them before any network work.
  // `versions` alone asks for the versions to pick from.
  const { versions: versionsView, assignments } = settingsArgs(ctx.positionals.slice(1));
  const writing = assignments.length > 0;

  // The document is owner-gated in both directions, so a show needs the key
  // just as a write does.
  const ag = await buildClient(ctx.env, { withWallet: true });
  const sealId = await resolveSealId(ag, ref, raw!);
  const { settings: current, version } = await ag.agent.getSettings(sealId).catch((e: Error) => {
    // No row for this seal — a wrong attestor or a wrong id, not an internal fault.
    if (/HTTP 404/.test(e.message)) {
      throw new CliError('AGENT_NOT_FOUND', `no deployment for seal ${sealId} on this attestor`, {
        remedy: `${cmdStep('list')} shows the agents here`,
      });
    }
    throw e;
  });

  if (!writing) {
    // A 0g-harness agent can be pinned to versions the trust registry lists:
    // the show says which it runs on one line, `versions` lists them all.
    // Advisory: no registry, or an unreadable one, shows nothing.
    // LEGACY(framework-migration): the framework test; a retired framework has no versions.
    const framework = await frameworkOf(ctx.env.attestorUrl, sealId);
    const harness = isHarnessFramework(framework);
    const listed = harness ? await ag.agent.listedVersions().catch(() => null) : null;
    if (ctx.json) {
      emitOk({ sealId, settings: current, version, ...(listed ? { listedVersions: { sealed: listed.sealed, harness: listed.harness } } : {}) });
      return;
    }
    if (versionsView) {
      // LEGACY(framework-migration): an agent on a retired framework.
      if (!harness) print(`this agent runs ${framework ?? 'another framework'} — only a 0g-harness agent has versions to pick`);
      else if (!listed) print('the trust registry could not be read — no versions to show');
      else for (const line of renderListedVersions(listed, current?.versions)) print(line);
      return;
    }
    for (const line of renderSettings(current)) print(line);
    if (listed) {
      print(renderVersionsLine(listed, current?.versions));
      print(`pin a version: 0g-agentdna settings ${raw} versions`);
    }
    return;
  }

  // LEGACY(framework-migration): the whole check below, for an agent on a retired framework.
  // Before anything is signed: a 0g-harness switch in others=, or a version
  // pick, for an agent that runs another framework does nothing there, or
  // worse (cli/settings.ts).
  const frameworkBound = assignments.some(
    (a) => (a.key === 'others' || (VERSION_KEYS as readonly string[]).includes(a.key)) && a.value !== undefined,
  );
  if (frameworkBound) {
    const framework = await frameworkOf(ctx.env.attestorUrl, sealId);
    assertOthersFitFramework(assignments, framework);
    assertVersionsFitFramework(assignments, framework);
  }
  const next = applyAssignments(current, assignments);
  // Before anything is signed: a document with no model is the one state the
  // container cannot boot from and last-known-good cannot cover; a model
  // that cannot call tools fails every turn of a tool-driven framework.
  assertModelPresent(next, current !== null);
  // Subagents turned on with no models named: the main model's fast sibling, which the agent may pick per helper.
  const filled = await fillSubagentModels(current, next, (provider) => ag.agent.listModelCaps({ provider }));
  if (filled) note(filled);
  assertSubagentDefaultOffered(next);
  // LEGACY(framework-migration): the framework argument (hermes needs no tool model).
  await assertModelFitsFramework(assignments, next, await frameworkOf(ctx.env.attestorUrl, sealId), (provider) => ag.agent.listModelCaps({ provider }));
  const running = await runningServeBase(ctx.env.attestorUrl, sealId);
  const base = running.base;
  // The agent takes a provider switch only with a key for the new provider
  // in its credential set: asked for (Enter takes the key login saved) and
  // stored first. An image from before model keys in the set takes it at a
  // reset with the key.
  let pendingReset = false;
  if (changesProvider(current, next)) {
    const provider = next.provider ?? '0g-compute';
    const keyIO = { json: ctx.json, out: note, secret: readSecret, keyPrompt: commandKeyPrompt(ctx.json, note, { readPipe: false }) };
    if (await ensureModelKey(ag, sealId, provider, keyIO, base ? { agentUrl: base } : undefined) === 'unsupported') {
      requireConfiguredInferenceKey(provider);
      pendingReset = true;
    }
  }
  const warnings: string[] = [];
  // The catalog advisory runs inside setSettings, before it signs.
  const written = await ag.agent
    .setSettings(sealId, next, {
      baseVersion: version,
      // Only a write that sets the model or the provider: the advisory is
      // about that choice, not repeated on every later write.
      ...(touchesModel(assignments) ? {
        onWarn: (w: string) => {
          warnings.push(w);
          note(`warning: ${w}`);
        },
      } : {}),
    })
    .catch((e: unknown) => {
      // Someone else wrote this document since the read a moment ago. Report
      // what is actually stored and stop — re-applying the edit on top would
      // be this command deciding to discard their change.
      if (e instanceof SettingsConflictError) {
        throw new CliError('SETTINGS_CONFLICT', e.message, {
          remedy: `re-run the same command to apply your change on top of version ${e.currentVersion}`,
          details: { currentVersion: e.currentVersion, current: e.current, baseVersion: e.baseVersion },
        });
      }
      throw e;
    });

  // Stored is the authoritative act; the push below only makes it visible now.
  // A failure there is a warning, never an error: the document is already
  // saved and the next boot reads it, so reporting the write as failed would
  // be wrong and would tempt the owner into writing it again.
  let applied: string | undefined;
  // A REJECTION (the container answered and refused to render this document)
  // is not the same as an UNREACHABLE container: the latter applies on the
  // next boot, the former will refuse identically on the next boot too and
  // the agent stays on its last-known-good. Telling the owner "applies next
  // boot" for a rejection is a lie that hides an un-bootable document.
  let rejected = false;
  if (base && !pendingReset) {
    const agentId = await ag.agent.getAgentIdBySealId(sealId);
    await ag.agent
      .pushSettingsToContainer(base, agentId, next)
      .then((r) => {
        applied = r.note ?? 'applied to the running container';
      })
      .catch((e: unknown) => {
        if (requiresProviderReset(e)) {
          pendingReset = true;
          return;
        }
        const msg = explainError(e).message;
        // pushSettingsToContainer throws `… HTTP <n>: …` when the container
        // ANSWERED and refused; a bare fetch failure (no HTTP status) means
        // it was unreachable.
        rejected = /HTTP \d/.test(e instanceof Error ? e.message : String(e));
        // LEGACY(framework-migration): the hermes example in the refusal message.
        const w = rejected
          ? `stored, but the running container REFUSED it: ${msg} — a refused document does not boot, so the agent keeps its current configuration until you store one it accepts (e.g. an openai-format model for hermes)`
          : `stored, but the running container was unreachable: ${msg} — it applies on the next boot`;
        warnings.push(w);
        note(`warning: ${w}`);
      });
  }

  if (ctx.json) {
    emitOk({ sealId, settings: next, version: written.version, warnings, applied: applied ?? null, rejected, pendingReset, phase: running.phase ?? null, pushed: !!base });
    return;
  }
  for (const line of renderSettings(next)) print(line);
  note(
    pendingReset
      ? `saved; provider change pending — reset agent ${raw} with the ${next.provider} key (${shellStep(`reset ${raw}`)})`
      : applied
      ? `saved; ${applied}`
      : rejected
        ? 'saved, but the running container refused it (see the warning above); it will not boot as-is.'
        : base
          ? 'saved, but NOT applied: the running agent did not answer (see the warning above) — run the same command again to apply it now; otherwise it applies at the agent\'s next boot.'
          : running.phase && running.phase !== 'running'
            ? `saved. The agent is ${running.phase}: it applies when the agent starts.`
            : 'saved, but NOT applied yet: the attestor did not say where the agent runs — run the same command again to apply it now; otherwise it applies at the agent\'s next boot.',
  );
}

/**
 * The framework the deployment row records, or undefined when it cannot be
 * read (a legacy row, an unreachable attestor): the check it feeds then lets
 * the write through.
 * LEGACY(framework-migration): read only for the retired-framework checks.
 */
async function frameworkOf(attestorUrl: string | undefined, sealId: string): Promise<string | undefined> {
  if (!attestorUrl) return undefined;
  try {
    const r = await fetch(`${attestorUrl}/deployment/${sealId}`, { signal: AbortSignal.timeout(5000) });
    if (!r.ok) return undefined;
    return ((await r.json()) as { framework?: string | null }).framework ?? undefined;
  } catch {
    return undefined;
  }
}

/**
 * The running container's serve base and the agent's phase. `base` is unset
 * when there is nothing live to push to; `phase` is unset when the attestor
 * could not tell.
 *
 * Best-effort: this only decides whether the change can be applied NOW. The
 * document is already stored by the time this runs. A read that fails is
 * tried again twice, since a settings push that restarts the framework can
 * leave the attestor's row briefly without an address.
 *
 * Mirrors how the REPL resolves the same thing (cli/commands/interactive.ts):
 * prefer the attestor's own `url`, then the agent card's (stripping the
 * /hello path some builds leave on it), then the sandbox id on the proxy.
 */
async function runningServeBase(attestorUrl: string | undefined, sealId: string): Promise<{ base?: string; phase?: string }> {
  if (!attestorUrl) return {};
  for (let attempt = 0; attempt < 3; attempt++) {
    if (attempt) await new Promise((r) => setTimeout(r, 2000));
    try {
      const r = await fetch(`${attestorUrl}/deployment/${sealId}`, { signal: AbortSignal.timeout(5000) });
      if (r.status >= 400 && r.status < 500) return {};
      if (!r.ok) continue;
      const d = (await r.json()) as { phase?: string; url?: string; sandbox_id?: string; agent_card?: { url?: string } };
      if (d.phase && d.phase !== 'running') return { phase: d.phase };
      if (!d.phase) return {};
      let base = d.url ?? d.agent_card?.url?.replace(/\/hello$/, '');
      if (!base && d.sandbox_id) {
        const cfg = (await (await fetch(`${attestorUrl}/config`, { signal: AbortSignal.timeout(5000) })).json().catch(() => ({}))) as { sandbox_proxy_addr?: string };
        if (cfg.sandbox_proxy_addr) base = containerUrl(d.sandbox_id, cfg.sandbox_proxy_addr);
      }
      if (base) return { base, phase: 'running' };
    } catch {
      continue;
    }
  }
  return {};
}
