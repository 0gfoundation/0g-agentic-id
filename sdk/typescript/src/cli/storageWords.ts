import { momentWords } from './moment';

export interface StorageWords {
  lead: string;
  helps: string[];
}

interface ReasonRow {
  reasons: readonly string[];
  text: string;
  help: (o: { id: string | null; resetsAt: number | null; momentOf: (unix: number) => string }) => string[];
}

const REASON_TABLE: readonly ReasonRow[] = [
  {
    reasons: ['sponsor_cap', 'principal_budget'],
    text: 'this agent has used up its storage allowance for this month',
    help: (o) => [`allowance ${o.id} <a higher amount>`, ...(o.resetsAt !== null ? [`or wait until ${o.momentOf(o.resetsAt)}`] : [])],
  },
  {
    reasons: ['no_funds', 'runway', 'account_budget'],
    text: "the 0G account that pays for this agent's storage is empty",
    help: () => ['top it up at 0G Account'],
  },
  {
    reasons: ['sponsor_unfunded'],
    text: 'the 0G account that gives this allowance has no money in it',
    help: () => ['account topup'],
  },
  {
    reasons: ['sponsor_ending'],
    text: 'the storage allowance of this agent has ended',
    help: (o) => [`allowance ${o.id} <dollars>`],
  },
  {
    reasons: ['full'],
    text: 'this agent stores as much as its allowance pays for',
    help: (o) => [`allowance ${o.id} <a higher amount>`],
  },
];

export function storageReasonWords(
  reason: string,
  o: { id: string | null; resetsAt?: number | null; whose?: string; now?: number },
): StorageWords {
  const momentOf = (unix: number) => momentWords(unix, o.now ?? Date.now());
  const row = REASON_TABLE.find((r) => r.reasons.includes(reason));
  const lead = row ? row.text : `the storage service refuses this agent (${reason})`;
  const helps = row ? row.help({ id: o.id, resetsAt: o.resetsAt ?? null, momentOf }).filter((h) => o.id !== null || !h.startsWith('allowance ')) : [];
  if (o.whose && o.whose !== 'own') {
    return { lead: `the storage of agent ${o.whose} this one was cloned from: ${lead}`, helps: ['its owner has to help'] };
  }
  return { lead, helps };
}

export function storageCardMissingWords(state: string, o: { id: string | null }): StorageWords {
  const help = o.id ? [`allowance ${o.id} <dollars>`] : [];
  if (state === 'other') {
    return { lead: "a former owner's allowance pays for this agent; it needs one of yours to start", helps: help };
  }
  if (state === 'ending' || state === 'unpaid') {
    return { lead: 'the storage allowance of this agent has ended', helps: help };
  }
  return { lead: "this agent's data is on 0G Storage: it needs an allowance from your 0G account to start", helps: help };
}

const WARNING_PREFIX = 'storage refused: ';

/** The container's warning line (`storage refused: <reason>`) as the table's
 *  words, or null when the line is none of them. */
export function storageWarningWords(line: string, o: { id: string | null; resetsAt?: number | null; whose?: string; now?: number }): StorageWords | null {
  if (!line.startsWith(WARNING_PREFIX)) return null;
  return storageReasonWords(line.slice(WARNING_PREFIX.length).trim(), o);
}

/** One warning wherever an owner meets an agent: nobody pays for its
 *  storage, or it needs a card it has none of — null when nothing warns
 *  (a card that pays, a state this version does not know, no id to name).
 *  Without a card or with an offer nobody took, `needed` decides: until its
 *  data is on the new storage the agent's own wallet pays, as ever. */
export function storageWatchWords(o: { id: string; state: string; endsAt?: number | null; needed?: boolean | null; now?: number }): string | null {
  if (!o.id) return null;
  const help = ` — allowance ${o.id} <dollars>`;
  const until = o.endsAt ? momentWords(o.endsAt, o.now ?? Date.now()) : null;
  if (o.state === 'unpaid') {
    return `${until ? `nobody pays for its storage: its data is kept until ${until}, then deleted` : 'nobody pays for its storage: its data does not stay'}${help}`;
  }
  if (o.state === 'ending') {
    return `${until ? `its allowance ends ${until}: after that its data is deleted` : 'its allowance ends, its data does not stay after'}${help}`;
  }
  if (o.state === 'other') {
    return `a former owner's allowance pays for its storage: it needs one from your 0G account to start${help}`;
  }
  if (o.needed === true && (o.state === 'none' || o.state === 'waiting')) {
    return `its data is on 0G Storage and no allowance pays for it: give it one from your 0G account${help}`;
  }
  return null;
}
