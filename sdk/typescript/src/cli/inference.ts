import type { AgenticID } from '../AgenticID';
import type { Hash } from 'viem';
import { inferenceKeyFromEnv, loadApiKey } from './config';
import { CliError } from './errors';
import { requiresMintFirst } from '../Providers';
import { storeAfterMint } from '../legacy/modelKey';
import {
  DEFAULT_PERSONA_INFERENCE, deploymentFactsOf, needsDefaultSettings, storeDefaultSettings,
  type DeploymentFacts,
} from '../AttestorClient';

/** How the storage card of a new agent stood when its container was asked for. */
export type CardAtStart = 'given' | 'refused' | 'late';

/** A start waits this long for the storage card, from the accepted deploy on. */
const CARD_WAIT_MS = 60_000;
/** The attestor's own wait for it (`deploy_awaits_card`) is 20 s. */
const HELD_CARD_WAIT_MS = 19_000;

async function cardWithin(card: Promise<unknown>, ms: number): Promise<CardAtStart> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<CardAtStart>((resolve) => { timer = setTimeout(() => resolve('late'), Math.max(0, ms)); });
  try {
    return await Promise.race([card.then((): CardAtStart => 'given', (): CardAtStart => 'refused'), late]);
  } finally {
    clearTimeout(timer);
  }
}

/** Deploy using the current registry's routing requirements. Called after
 * the wizard's prompts/preflight so an edited compute route is rechecked. */
export async function deployWithInference(ag: AgenticID, params: {
  name: string; provider: string; model: string;
  provision: boolean; apiKey?: string;
  payFrom?: '0g-account' | 'deposit';
  maxHourlyMicros?: number;
  sealedImage?: string;
  /** Gives the new agent its storage card; called as soon as the deploy is
   *  accepted. A container learns at its boot where the agent's data goes: an
   *  attestor that says so holds the boot for the card (`deploy_awaits_card`),
   *  at another one the container is asked for only once the agent is minted
   *  and the card is in force. A card that is refused, or takes too long (20 s
   *  or a minute), holds nothing up: that first run keeps the data without. */
  giveCard?: (sealId: Hash) => Promise<unknown>;
  cardWaitMs?: number;
  /** When the container is asked for on its own: called at the mint.
   *  `beforeStart`: how the card stands, right before that start or, with the
   *  container already on its way, once the agent is minted. */
  onMinted?: (agentId: string, sealId: Hash) => void;
  beforeStart?: (at: { agentId: string; sealId: Hash; card: CardAtStart | null }) => void | Promise<void>;
}) {
  const definition = (await ag.agent.refreshProviders()).find((p) => p.id === params.provider);
  if (!definition) throw new CliError('INFERENCE_PROVIDER_UNSUPPORTED', `unknown provider: ${params.provider}`);
  const withCard = params.provision && !!params.giveCard;
  const isHeld = withCard && !!(await ag.attestorConfig().catch(() => null))?.storage?.deploy_awaits_card;
  const mintFirst = requiresMintFirst(definition) || (withCard && !isHeld);
  await ag.agent.assertProviderSupported(params.provider, { maxAgeMs: 10_000 });
  const deployment = await ag.agent.deploy({
    name: params.name,
    description: 'deployed from 0g-agentdna',
    inference: { provider: params.provider, model: params.model },
    ...(params.provision && !mintFirst ? { sandbox: { apiKey: params.apiKey, ...(params.payFrom ? { payFrom: params.payFrom } : {}), ...(params.maxHourlyMicros !== undefined ? { maxHourlyMicros: params.maxHourlyMicros } : {}), ...(params.sealedImage ? { sealedImage: params.sealedImage } : {}) } } : {}),
    ...(isHeld && !mintFirst ? { awaitStorageCard: true } : {}),
  });
  const card = params.provision ? params.giveCard?.(deployment.sealId) : undefined;
  const cardUntil = Date.now() + (params.cardWaitMs ?? (mintFirst ? CARD_WAIT_MS : HELD_CARD_WAIT_MS));
  card?.catch(() => undefined);
  const mint = await ag.agent.waitForMint(deployment.sealId, { timeoutMs: 180000, before: deployment.stagesBefore, ...(mintFirst ? { pollIntervalMs: 1_000 } : {}) });
  const agentId = String((mint as { agentId?: unknown }).agentId ?? mint);
  if (mintFirst && params.provision) params.onMinted?.(agentId, deployment.sealId);
  // deploy stored the key in the set as it created the agent (a mint-first
  // start stores it itself); an older attestor takes it now.
  const apiKey = params.apiKey;
  if (apiKey && params.provision && !mintFirst) {
    await storeAfterMint(deployment, () => ag.credentials.setModelKey(deployment.sealId, params.provider, apiKey, { push: false }).then(() => true, () => false));
  }
  // A mint-only agent also keeps the chosen pin as its settings document, so
  // the container a later reset starts boots on it whatever happens to the
  // copy in the minted persona.
  if (mintFirst || !params.provision) {
    await ag.agent.setSettings(deployment.sealId, { provider: params.provider, model: params.model }, { baseVersion: 0 });
  }
  if (params.provision && (mintFirst || card)) {
    const cardStands = card ? await cardWithin(card, cardUntil - Date.now()) : null;
    await params.beforeStart?.({ agentId, sealId: deployment.sealId, card: cardStands });
  }
  if (mintFirst && params.provision) {
    await ag.agent.start(deployment.sealId, {
      provider: params.provider, apiKey: params.apiKey, secretEnv: 'sealed',
      ...(params.payFrom ? { payFrom: params.payFrom } : {}),
      ...(params.maxHourlyMicros !== undefined ? { maxHourlyMicros: params.maxHourlyMicros } : {}),
      ...(params.sealedImage ? { sealedImage: params.sealedImage } : {}),
    });
  }
  return { deployment, agentId };
}

export function configuredInferenceKey(provider: string, env: NodeJS.ProcessEnv = process.env): string | null {
  if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(provider)) throw new CliError('BAD_FLAG', 'invalid inference provider ID');
  return inferenceKeyFromEnv(provider, env) || loadApiKey(provider, env);
}

export function requireConfiguredInferenceKey(provider: string, env: NodeJS.ProcessEnv = process.env): string {
  const key = configuredInferenceKey(provider, env);
  if (!key) throw new CliError('INFERENCE_KEY_REQUIRED', `no API key registered for ${provider}`, {
    remedy: `run login and register the ${provider} key, then repeat the command`,
  });
  return key;
}

/** A failed owner settings read must not select a different provider or key. */
export async function agentInferenceProvider(ag: AgenticID, sealId: Hash): Promise<string> {
  const { settings } = await ag.agent.getSettings(sealId);
  return checkedProvider(settings?.provider ?? '0g-compute');
}

export type { DeploymentFacts };

/** Read {@link DeploymentFacts} from the public `/deployment/:sealId`. */
export async function readDeploymentFacts(attestorUrl: string, sealId: Hash): Promise<DeploymentFacts> {
  let row: Record<string, unknown>;
  try {
    const r = await fetch(`${attestorUrl.replace(/\/$/, '')}/deployment/${sealId}`, { signal: AbortSignal.timeout(10_000) });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    row = (await r.json()) as typeof row;
  } catch (e) {
    throw new CliError('UNKNOWN', `cannot read /deployment/${sealId}: ${e instanceof Error ? e.message : String(e)}`, {
      remedy: 'check the attestor is reachable, then repeat the command',
    });
  }
  return deploymentFactsOf(row);
}

export async function factsAsked(asked: { row: Promise<Record<string, unknown> | null> }, attestorUrl: string, sealId: Hash): Promise<DeploymentFacts> {
  const row = await asked.row;
  return row ? deploymentFactsOf(row) : readDeploymentFacts(attestorUrl, sealId);
}

/** The provider a reset uses, and the settings document it stores first. */
export interface ResetInferencePlan {
  provider: string;
  /** Stored as the agent's first settings document before the reset. */
  seed?: { provider: string; model: string };
  /** Said to the owner when the agent has no settings document and keeps none. */
  note?: string;
}

/**
 * The provider a reset uses, and whether the default model is stored first:
 * the SDK's rule ({@link needsDefaultSettings}, which `start` and `reset`
 * also apply). Nothing is written here; {@link applyResetInference} stores the
 * document once the owner has passed the reset's prompts, so a reset
 * cancelled at a prompt writes nothing.
 */
export async function resetInferencePlan(ag: AgenticID, sealId: Hash, facts: DeploymentFacts | Promise<DeploymentFacts>): Promise<ResetInferencePlan> {
  const [row, { settings, version }] = await Promise.all([facts, ag.agent.getSettings(sealId)]);
  if (settings === null && version === 0) {
    if (needsDefaultSettings(row, version)) {
      const seed = { ...DEFAULT_PERSONA_INFERENCE };
      return { provider: seed.provider, seed };
    }
    return {
      provider: '0g-compute',
      note: 'no settings yet: the container uses the model chosen at mint (change it with settings)\n',
    };
  }
  return { provider: checkedProvider(settings?.provider ?? '0g-compute') };
}

/** Store a plan's settings document (see {@link resetInferencePlan}). */
export async function applyResetInference(
  ag: AgenticID,
  sealId: Hash,
  plan: ResetInferencePlan,
  note: (line: string) => void,
): Promise<void> {
  if (plan.seed) {
    // A document written since the plan was made is kept, not replaced.
    if (await storeDefaultSettings(ag.agent, sealId)) {
      note(`no settings yet: set provider=${plan.seed.provider} model=${plan.seed.model} (change them with settings)\n`);
    } else {
      note('settings were written meanwhile: kept\n');
    }
  } else if (plan.note) {
    note(plan.note);
  }
}

function checkedProvider(provider: string): string {
  if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(provider)) throw new CliError('BAD_FLAG', 'invalid inference provider ID');
  return provider;
}

export function requiresProviderReset(error: unknown): boolean {
  return /CREDENTIAL_PROVIDER_MISMATCH|CREDENTIAL_ROUTE_MISMATCH|PROVIDER_BOUND_CREDENTIAL_REQUIRED/.test(error instanceof Error ? error.message : String(error));
}
