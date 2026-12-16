// Types for scanner.js, so the Workers half (TypeScript) can import the same file.

export type Decision = 'ALLOW' | 'WARN' | 'BLOCK';

export type FindingCode =
  | 'TAG_SMUGGLING'
  | 'BIDI_OVERRIDE'
  | 'INVISIBLE_CHAR'
  | 'HOMOGLYPH'
  | 'OBFUSCATED_PAYLOAD'
  | 'PROMPT_INJECTION'
  | 'HIDDEN_COMMENT'
  | 'TOOL_OVERRIDE'
  | 'REMOTE_EXEC'
  | 'LOCAL_EXEC'
  | 'ENV_INJECTION'
  | 'SECRET_EXFIL'
  | 'AGENT_PERSISTENCE'
  | 'MARKDOWN_EXFIL'
  | 'DNS_EXFIL'
  | 'SECRET_PATH_MENTION'
  | 'UNLISTED_EGRESS';

export interface FindingParams {
  n?: number;
  text?: string;
  path?: string;
  host?: string;
  word?: string;
  looks?: string;
}

export interface Finding {
  code: string;
  /** 1-based line in the file; 0 when the finding is in text the scanner decoded (see `where`) */
  line: number;
  /** a fixed English sentence, kept for API clients; people see describe(finding, locale) instead */
  detail: string;
  /** the same facts without language (count, path, host, quoted text, ...); absent in rows stored before it existed */
  params?: FindingParams;
  /** set when `line` is 0: hidden (Unicode tags), decoded (base64) or mcp (a JSON string value) */
  where?: 'hidden' | 'decoded' | 'mcp';
}

export interface Policy {
  blockInvisible: boolean;
  blockRemoteExec: boolean;
  blockExfil: boolean;
  blockInjection: boolean;
  blockPersistence: boolean;
  warnScore: number;
  blockScore: number;
  egressDomains: string[];
}

export type PolicyPreset = 'strict' | 'balanced' | 'monitor';

export interface InspectInput {
  name?: unknown;
  kind?: unknown;
  content?: unknown;
}

export type InspectResult =
  | { ok: false; status: 400 | 413; error: string }
  | {
      ok: true;
      status: 200 | 403;
      name: string;
      kind: 'skill' | 'mcp';
      size: number;
      decision: Decision;
      riskScore: number;
      capabilities: string[];
      findings: Finding[];
      findingCodes: string[];
      hidden: string;
    };

export const MAX_BYTES: number;
export const DEFAULT_POLICY: Readonly<Policy>;
export const POLICY_PRESETS: Readonly<Record<PolicyPreset, Readonly<Omit<Policy, 'egressDomains'>>>>;
export function policyPresetName(policy: Policy): PolicyPreset | 'custom';
export function inspect(input: InspectInput | null | undefined, policy?: Partial<Policy>): InspectResult;
export function normalizePolicy(policy?: Partial<Policy>): Policy;
export function utf8Length(text: string): number;
export function decodeBase64(s: string): string;
export function hostOf(url: string): string;
export function hostAllowed(host: string, domains: string[]): boolean;
export function stripInvisible(text: string): string;
/** Folds Cyrillic / Greek look-alikes in mixed-script words back to Latin; same length and line numbers. */
export function scanHomoglyphs(text: string): { findings: Finding[]; folded: string };
export function decide(findings: Finding[], policy: Policy): { decision: Decision; riskScore: number };
