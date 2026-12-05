import type { CallResult, Command, Query, TalkRow, ViewEvent } from './index.js';
import type { Socket } from 'node:net';

export declare function uniqueEndpoint(prefix?: string): string;

export declare class FakeNodeError extends Error {
  constructor(code: string, message: string);
  code: string;
}

export interface FakeConnection {
  socket: Socket;
  views: Map<number, (() => void) | undefined>;
  calls: Command[];
}

export interface FakeNode {
  endpoint: string;
  connections: Set<FakeConnection>;
  dropConnections(): void;
  close(): Promise<void>;
}

export declare function startFakeNode(opts: {
  endpoint?: string;
  /** Return `undefined` to send no response. Throw a FakeNodeError to refuse. */
  onCall: (cmd: Command, conn: FakeConnection) => CallResult | undefined | Promise<CallResult | undefined>;
  onView?: (query: Query, emit: (event: ViewEvent) => void, conn: FakeConnection) => (() => void) | undefined;
}): Promise<FakeNode>;

export declare const FACE_COMMANDS: Set<string>;

export interface FakeTalkNode extends FakeNode {
  rows: TalkRow[];
  replies: { id: string; text: string; at: number }[];
  asks: { about?: string; text: string }[];
  claims: string[];
  calls: Command[];
  loseNextClaimAck: boolean;
  row(id: string): TalkRow | undefined;
  addRow(row: Partial<TalkRow>): TalkRow;
  update(id: string, patch: Partial<TalkRow>): TalkRow;
}

export declare function startFakeTalkNode(opts?: { endpoint?: string; rows?: Partial<TalkRow>[] }): Promise<FakeTalkNode>;
