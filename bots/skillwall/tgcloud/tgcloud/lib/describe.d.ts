// Types for describe.js, so the Workers half (TypeScript) can import the same file.
import type { FindingParams } from './scanner';

export function describe(finding: { code: string; detail?: string; params?: FindingParams } | null | undefined, locale: string): string;
export function localeOf(languageCode: string | null | undefined): 'tr' | 'en';
