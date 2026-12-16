/**
 * @file browser.ts
 * @description The browser entry point (`@0gfoundation/0g-agentdna/browser`):
 * the parts the console needs — logging in once with the wallet, acting
 * through the record, listing and revoking — with none of the CLI's or the
 * Node-only code's dependency on built-ins. `npm test` bundles this entry
 * and refuses any bundler-visible Node import.
 */

export * from './Delegations';
export * from './DelegationLogin';
export { AttestorClient } from './AttestorClient';
export { makeAgentClient } from './AgentClient';
export { AgenticID as AgentDNA } from './AgenticID';
export type { DelegationsApi } from './AgenticID';
