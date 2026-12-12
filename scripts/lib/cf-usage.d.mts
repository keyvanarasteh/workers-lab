export type UsageLevel = 'ok' | 'warn' | 'critical' | 'unknown';

export interface UsageMetric {
  id: string;
  label: string;
  used: number | null;
  limit: number;
  unit: string;
  daily: boolean;
  level: UsageLevel;
  note?: string;
}

export interface WorkerUsage {
  name: string;
  requests: number;
  errors: number;
  cpuP99Ms: number;
  exceeded: number | null;
  level: UsageLevel;
}

export interface UsageReport {
  at: string;
  day: string;
  metrics: UsageMetric[];
  workers: WorkerUsage[];
}

export function collectUsage(opts: {
  accountId: string;
  token: string;
  fetch?: typeof fetch;
  now?: Date;
}): Promise<UsageReport>;

export function worst(report: UsageReport): UsageLevel;
