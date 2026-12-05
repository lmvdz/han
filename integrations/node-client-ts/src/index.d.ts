// Types of the node API this client speaks. The full, generated set is apps/han-gui/src/gen/node-api.ts; these are
// the parts a bridge or a face needs, with every enum open to variants this file does not list.

/** NodeError: why a call or a view failed. */
export interface NodeError {
  code: 'denied' | 'invalid' | 'not_found' | 'unavailable' | 'presence_required' | 'conflict' | (string & {});
  message: string;
  retry_after_ms?: number | null;
  [k: string]: unknown;
}

export type TalkState = 'held' | 'runnable' | 'declined' | 'reply' | 'ask' | 'joined';
export type TrustEffects = 'deny' | 'ask' | 'policy';

export interface TalkTerms {
  price_micros: number;
  currency: string;
  due?: number;
  criteria: string;
}

/** A message another node sent to this one (a row of the `talk` view). */
export interface TalkRow {
  key: string;
  id: string;
  from: string;
  actor?: string;
  level: string;
  auto_run: boolean;
  effects: TrustEffects;
  state: TalkState;
  /** The agent card it is for; empty for the front door. */
  to: string;
  routed_from?: string;
  text: string;
  in_reply_to?: string;
  terms?: TalkTerms;
  hold?: string;
  deadline?: number;
  at: string;
  replied: boolean;
  task?: string;
  started: boolean;
  /** A bridge claimed it (`talk_claim`); absent on a node without claims. */
  claimed?: boolean;
}

export type Row =
  | { view: 'talk'; row: TalkRow }
  | { view: 'talk_dropped'; row: { key: string; dropped: number } }
  | { view: string; row: { key: string; [k: string]: unknown } };

export type DiffOp =
  | { op: 'insert'; index: number; row: Row }
  | { op: 'update'; row: Row }
  | { op: 'remove'; key: string }
  | { op: 'move'; key: string; index: number };

export type ViewEvent =
  | { type: 'snapshot'; seq: number; rows: Row[]; total: number; offset: number; next_cursor?: string; now_ms: number }
  | { type: 'diff'; seq: number; ops: DiffOp[]; total: number; offset: number; next_cursor?: string; now_ms: number }
  | { type: 'resnapshot'; seq: number; rows: Row[]; total: number; offset: number; next_cursor?: string; now_ms: number }
  | { type: 'resync'; seq: number }
  | { type: 'end'; seq: number }
  | { type: 'failed'; seq: number; error: NodeError };

export interface Window {
  filter?: Record<string, unknown>;
  limit?: number;
  cursor?: string;
  from_end?: boolean;
  before?: string;
}

/** A Query: `{type: 'talk', window}`, `{type: 'contacts', window}`, … (internally tagged, snake_case). */
export type Query =
  | { type: 'talk'; window?: Window }
  | { type: 'contacts'; window?: Window }
  | { type: string; window?: Window; [k: string]: unknown };

/** A Command (internally tagged by `type`, snake_case), e.g. `{type: 'talk_reply', id, text}`. */
export type Command =
  | { type: 'talk_claim'; id: string }
  | { type: 'talk_reply'; id: string; text: string; terms?: TalkTerms }
  | { type: 'talk_ask'; about?: string; text: string }
  | { type: 'talk_route'; id: string; agent: string }
  | { type: 'talk_send'; to: string; agent?: string; text: string; addrs?: string[]; relays?: string[]; in_reply_to?: string }
  | { type: 'cards_list' }
  | { type: string; [k: string]: unknown };

/** A CallResult (internally tagged by `type`), e.g. `{type: 'done'}` or `{type: 'talk_sent', id, held}`. */
export type CallResult =
  | { type: 'done' }
  | { type: 'talk_sent'; id: string; held: boolean; hold?: string }
  | { type: string; [k: string]: unknown };

export declare const MAX_LINE: number;

/** `\\.\pipe\<endpoint>` on Windows (unless already a pipe path), the socket path elsewhere. */
export declare function pipePath(endpoint: string): string;
/** `<endpoint>-host`: the host-class connection integrations and bridges use. */
export declare function hostEndpoint(endpoint: string): string;
export declare function applyDiff(rows: Row[], ops: DiffOp[]): Row[];
export declare function rowKey(row: Row): string | undefined;

export declare class NodeRpcError extends Error {
  constructor(code: string, message: string, opts?: { rpcCode?: number; data?: NodeError });
  /** The NodeError's code (`conflict`, `invalid`, …), or `rpc` for a JSON-RPC protocol error. */
  code: NodeError['code'] | 'rpc';
  rpcCode: number;
  data?: NodeError;
  toNodeError(): NodeError;
}

export declare class NodeClient {
  /** `null` after `close()`; the NodeRpcError (`unavailable`) when the node went away. */
  readonly closed: Promise<NodeRpcError | null>;
  readonly isClosed: boolean;
  call(cmd: Command): Promise<CallResult>;
  /** Returns the unsubscribe function synchronously; a refusal arrives as a `failed` event. */
  view(query: Query, onEvent: (event: ViewEvent) => void): () => void;
  /** Keeps the window's rows; resubscribes on resync or a seq gap. Returns the stop function. */
  follow(
    query: Query,
    onRows: (rows: Row[], event: ViewEvent) => void,
    onEnd?: (error: NodeError | null) => void,
  ): () => void;
  close(): void;
}

export declare function connect(endpoint: string, opts?: { connectTimeoutMs?: number }): Promise<NodeClient>;
