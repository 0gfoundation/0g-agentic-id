/**
 * @file index.ts
 * @description Entry point for 0g-agentdna.
 *
 * One facade (`AgentDNA`; legacy alias `AgenticID`): intent namespaces — `agent` (lifecycle:
 * deploy/clone/transfer + reads + agent-seal gas) and `reputation` (serve-proof
 * + feedback), and `admin` (attestor-wide provider publication) — plus top-level `ack`/`ackStatus` (trust roots) and
 * `deposit`/`getBalance` (sandbox balance). Construct once with rpc + addresses.
 *
 * @example
 * ```typescript
 * import { AgentDNA } from '@0gfoundation/0g-agentdna';
 * const ag = new AgentDNA({ addresses, account });  // addresses from DEPLOYMENT.md §6 / your config
 * ```
 */

// Node < 18 has no global fetch; without this guard the first bootstrap
// (fromAttestor) or chain read fails with a bare "fetch is not defined" from
// deep in the call stack. package.json `engines` isn't enforced by npm by
// default, so turn the miss into an actionable message at import time.
if (typeof (globalThis as { fetch?: unknown }).fetch !== 'function') {
  throw new Error(
    '0g-agentdna requires a global fetch (Node >= 18). ' +
      'On Node < 18 either upgrade Node or polyfill globalThis.fetch.',
  );
}

// ── Facade + namespaces ──
export { AgenticID as AgentDNA, AgenticID, AgentApi, AdminApi, ReputationApi } from './AgenticID';
export type { DelegationsApi, SandboxPlacement } from './AgenticID';
export type { ContainerStatus, DeployAccepted, WaitLevel, ModelKeyLifecycleOpts } from './AgenticID';
export { SandboxSellerError, AccountRefusedError } from './SandboxSeller';
export {
  AgentStorageError, StorageCardMissingError, StorageCardRefusedError, StorageRefusedError,
  STORAGE_AUTH_DOMAIN, STORAGE_STATES, storageAuthMessage, storageOfRow, agentStorageOf,
  offerStorageCard,
} from './AgentStorage';
export type { GiveCardOpts, GiverSignIn, OfferStorageCardOpts, GiverWallet, StorageAccountService } from './AgentStorage';
export { storageReasonWords, storageCardMissingWords, storageWarningWords } from './StorageWords';
export type { StorageWords } from './StorageWords';
export type { AgentStorageStatus, StorageConfig, StorageOffer, CardState, StorageRowOfDeployment } from './AgentStorage';
export type { SandboxAccount } from './SandboxAccount';
export { AccountServiceError, walletSigninMessage } from './AccountService';
export type { AccountRow, Sponsorship, ProductBalance } from './AccountService';
export { sandboxOffer, SandboxOfferError } from './SandboxOffer';
export type { SandboxOffer } from './SandboxOffer';
export { StopRefusedError, RequestRefusedError } from './AgenticID';
export type { LastRefused } from './AgenticID';
export type { SandboxPayFrom, SandboxBrokerConfig, AttestorPublicConfig } from './context';
export { fetchReleases, releaseNoticeOf, agentMigrationOf } from './Releases';
export type { ReleaseNotice, ReleaseMigration, AgentMigration, MigrationState } from './Releases';
export { makeAgentClient } from './AgentClient';
export {
  sandboxCanonical,
  sandboxGrantBody,
  sandboxGrantRequest,
  sandboxGrantStatus,
  ensureSandboxGrant,
  SandboxGrantUnavailableError,
  SandboxGrantMissingError,
  SandboxGrantSupersededError,
  SandboxGrantUnknownError,
  GRANT_RELAY_TIMEOUT_MS,
  GRANT_STATUS_RETRY_DELAY_MS,
  GRANT_STATUS_ATTEMPTS,
} from './SandboxGrant';
export type {
  SandboxGrantInfo, SandboxGrantStatus, SandboxCanonicalInput, SandboxEnvelope,
  EnsureSandboxGrantOptions, EnsureSandboxGrantResult, GrantSigner,
} from './SandboxGrant';
export type { KnownAgent } from './AgenticID';
export type {
  AgentClient, AgentIdentity, AgentServiceEntry, AgentRoute, ChatMessage, ChatCompletion, AgentTask,
  AgentActivityInfo, AgentActivityStop, AgentActivityDetail, AgentStep, AgentStepText, AgentStepToolCall, AgentTurnSteps, AgentCommandOutput, HarnessTaskSteps, SkillProposal, SkillProposalState, SkillProposalSummary, AgentTaskInfo, AgentTaskStop, AgentInbox, AgentInboxMessage, AgentSchedule, AgentEvent,
  ChatImage, ChatNotice, UploadedFile, SteerResult, AgentSession, AgentSessionMessage, AgentSessionMessages, SessionPromptResult, HarnessTask, HarnessTaskState, HarnessTaskRecord, HarnessTaskSummary, HarnessTaskFeedEvent, CreateTaskOptions, TaskInputResult, SteerState, AgentFile, AgentFileDir,
} from './AgentClient';
export { mcpServices, withImages } from './AgentClient';
export { AGENT_FRAMEWORK, defaultIData, DEFAULT_PERSONA_INFERENCE, deploymentFactsOf, needsDefaultSettings, storeDefaultSettings } from './AttestorClient';
export type { DeploymentFacts } from './AttestorClient';
export type { DefaultIDataParams } from './AttestorClient';
export type { AgenticIDConfig as AgentDNAConfig, AgenticIDConfig, CredentialMarkRecord } from './context';
export {
  AgentOutOfScopeError, MissingPermissionError, OwnerWalletRequiredError, recordHeaders, requireDelegatedAgent, requireDelegatedPermission,
} from './context';

// ── Namespace implementation classes (advanced / typing) ──
export { SandboxClient } from './SandboxClient';
export { AgenticIDClient } from './AgenticIDClient';
export type { IntelligentDataResult } from './AgenticIDClient';
export { ReputationClient, MAX_ABS_FEEDBACK_VALUE } from './ReputationClient';
export { AttestorClient, CLONE_DOMAIN, CLONE_CONTRACT_DOMAIN, DEPLOY_DOMAIN, b64encode } from './AttestorClient';
export type { CloneParams, DeployParams, IDataInput, DeployCloneResponse } from './AttestorClient';
export { OPERATOR_DOMAIN, OperatorConflictError, OperatorCheckpointSupersededError } from './Operators';
export type { OperatorState, OperatorOptions, OperatorCheckpoint, RuntimeBinding } from './Operators';
export {
  DELEGATION_DOMAIN_NAME,
  DELEGATION_DOMAIN_VERSION,
  DELEGATION_KINDS,
  DELEGATION_REFUSALS,
  DELEGATION_RECORD_HEADER,
  DELEGATION_SIGNATURE_HEADER,
  DELEGATION_REVOKE_TAG,
  DELEGATION_LIST_TAG,
  SESSION_MAX_SECONDS,
  SESSION_PRESET,
  OPERATOR_ALLOWED,
  DELEGATION_PERMISSIONS,
  isDelegationPermission,
  SEALED_TAG_PERMISSIONS,
  ISSUED_AT_MAX_FUTURE_SECONDS,
  RECORD_TIMESTAMP_MAX,
  delegationTypedData,
  delegationTypes,
  delegationDigest,
  parseDelegationRecord,
  parseDelegationRecordB64,
  delegationRecordWireB64,
  delegationHeaders,
  listedDelegationOf,
  checkDelegation,
  checkDelegationRules, DELEGATION_REVOKE_ALL_TAG,
  verifyDelegationSignature,
} from './Delegations';
export type {
  DelegationCutoffs, DelegationRecord, DelegationDomain, DelegationKind, DelegationRefusal, DelegationVerdict, ListedDelegation,
} from './Delegations';
export * from './DelegationLogin';
export { createOperatorRecord, registerDelegation } from './DelegationRecords';
export type { CreateOperatorRecordOptions, IssuedDelegation, RecordSigner } from './DelegationRecords';
// Sealed secret env (issue #166): the inference key sealed to the agent's
// agentSeal key instead of riding the signed envelope in clear.
export { SECRET_ENV_SCHEME, SECRET_ENV_VAR, SecretEnvRefusedError, sealSecretEnv } from './secretEnv';
export type { SecretEnvMode, SecretEnvRefusalCode } from './secretEnv';

// ── Owner settings (the opaque-to-attestor configuration document) ──
export {
  SETTINGS_DOMAIN,
  THINKING_LEVELS,
  SETTINGS_FIELDS,
  ZG_COMPUTE_PROVIDER,
  ROUTER_MODELS_URL,
  canonicalSettings,
  settingsAuthMessage,
  SettingsConflictError,
  sha256Hex,
  modelAdvisory,
  fetchRouterModelIds,
  versionPicksProblem,
} from './Settings';
export type { SettingsDoc, ThinkingLevel, VersionPicks } from './Settings';
export {
  CredentialsApi,
  CredentialsConflictError,
  CredentialsUnverifiedError,
  credentialSetTypes,
  approvalTypes,
  definitionOf,
  inputOf,
  credentialPlaintext,
  modelKeyName,
  MODEL_KEY_PREFIX,
  webLoginSite,
  MAX_WEB_LOGIN_SITES,
  CREDENTIALS_DOMAIN_NAME,
  CREDENTIALS_DOMAIN_VERSION,
  CREDENTIAL_SETS_WALLET_MESSAGE,
} from './Credentials';
export type {
  CredentialSetSigner,
  CredentialWriteOpts,
  AppliedSet,
  CredentialSigner,
  CredentialMCP,
  CredentialBrowser,
  CredentialInput,
  CredentialDefinition,
  CredentialDocument,
  CredentialPosition,
  TokenRequestTemplate,
  PendingCredentialRequest,
  CredentialInference,
  ModelKeyInUse,
  ModelKeysView,
  LoadedCredentials,
  SealedModelKey,
} from './Credentials';

// ── Reputation: serve-proof transport + verification ──
export {
  ServeSession,
  SERVE_PROOF_HEADER,
  parseServeProofHeader,
  proofFromResponse,
  captureProof,
  taskRevealOf,
  proofRecordingFetch,
} from './ServeSession';
export type { ServeSessionOptions, ProofVerification, TaskExchange } from './ServeSession';

// ── ServeProof utilities ──
export {
  buildServeProofMessageHash,
  buildServeProofSigningHash,
  buildServeProof,
  signServeProof,
  verifyServeProofSignature,
  serveProofLayers,
  SERVE_PROOF_VERSION,
  SERVE_PROOF_V2_TAG,
} from './ServeProof';
export type { BuildServeProofHashParams, BuildServeProofSigningHashParams, ServeProofLayers } from './ServeProof';
export { TRUST_KINDS, trustRegistryOf, isListed, listedHashes } from './TrustRegistry';
export type { TrustKind } from './TrustRegistry';
// ── Clone upstream merge (docs/clone-merge.md) ──
export { MERGED_ROLES, MERGE_END_STATES, UPSTREAM_ROLE, mergeEnded, mergeStatusOf, mergedRoleHashes, upstreamDigest, upstreamRecordOf } from './UpstreamMerge';
export type { MergeState, MergeStatus, UpstreamInfo } from './UpstreamMerge';
export { taskHashOf, requestUriOf, requestUriCandidates } from './taskHash';

// ── Types ──
export type {
  IntelligentData,
  ServeProof,
  Feedback,
  FeedbackSummary,
  ServeData,
  ServeLayers,
  GiveFeedbackParams,
  GiveFeedbackResult,
  TaskReveal,
  AppendResponseParams,
  ReadAllFeedbackParams,
  GetSummaryParams,
  SignatureRecord,
} from './types';

// ── Constants ──
// Protocol-level, stable. Contract addresses are NOT exported — they're a
// deployment artifact (see contracts/DEPLOYMENT.md §6); pass them explicitly.
export {
  ZERO_G_TESTNET,
  ZERO_G_MAINNET,
  RPC_URL,
  CHAIN_ID,
  RECEIPT_WAIT,
} from './constants';
export type { ContractAddresses } from './constants';

// ── ABIs (advanced usage) ──
export {
  agenticIDAbi,
  trustRegistryAbi,
  cloneGateAbi,
  standardCloneAuthorizerAbi,
  canonicalReputationAbi,
  verifiedFeedbackAbi,
  feedbackBatcherAbi,
  tappRegistryAbi,
  sandboxServingAbi,
} from './abi';

export { listInferenceProviders, inferenceProvider, providerWebSearch, routeHash } from './Providers';
export type { InferenceProvider, InferenceFormat, InferenceModel, ProviderRegistrySnapshot, ProviderRegistryPin } from './Providers';
