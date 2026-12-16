import { hex, hmacSha256, HttpError, safeEqual } from '@workers-lab/engine';

/** A signed batch older or newer than this is refused, and a seen signature is remembered for twice as long. */
export const SIG_WINDOW_SEC = 300;
export const MAX_BODY_BYTES = 64 * 1024;
/** Shorter secrets are treated as unset: the endpoint stays closed. */
export const MIN_SECRET_LEN = 32;

const SENSOR = /^[a-z0-9][a-z0-9-]{0,31}$/;

/** `sha256=<hex>` over `<timestamp>.<sensor>.<body>` with the shared INGEST_SECRET. The shipper script does the same. */
export async function sign(secret: string, ts: number, sensor: string, body: string): Promise<string> {
  return `sha256=${hex(await hmacSha256(secret, `${ts}.${sensor}.${body}`))}`;
}

export interface VerifiedBatch {
  sensor: string;
  body: string;
  signature: string;
}

/**
 * Fail closed at every step: no secret, a missing header, a stale clock, a big body or a wrong signature
 * is a 4xx before a single line is parsed.
 */
export async function verifyIngest(req: Request, secret: string, now: number): Promise<VerifiedBatch> {
  if (secret.length < MIN_SECRET_LEN) throw new HttpError(403, 'Ingest is disabled');

  const sensor = req.headers.get('x-fla-sensor') ?? '';
  const tsText = req.headers.get('x-fla-timestamp') ?? '';
  const signature = req.headers.get('x-fla-signature') ?? '';
  if (!SENSOR.test(sensor) || !/^\d{10}$/.test(tsText) || !/^sha256=[0-9a-f]{64}$/.test(signature)) {
    throw new HttpError(401, 'Missing or malformed signature headers');
  }
  const ts = Number(tsText);
  if (Math.abs(now - ts) > SIG_WINDOW_SEC) throw new HttpError(401, 'Timestamp outside the allowed window');

  const declared = Number(req.headers.get('content-length') ?? '0');
  if (declared > MAX_BODY_BYTES) throw new HttpError(413, 'Body too large');
  const bytes = new Uint8Array(await req.arrayBuffer());
  if (bytes.byteLength > MAX_BODY_BYTES) throw new HttpError(413, 'Body too large');
  if (bytes.byteLength === 0) throw new HttpError(400, 'Empty batch');
  let body: string;
  try {
    body = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(bytes);
  } catch {
    throw new HttpError(400, 'Body is not UTF-8 text');
  }

  const expected = await sign(secret, ts, sensor, body);
  if (!safeEqual(expected, signature)) throw new HttpError(401, 'Bad signature');
  return { sensor, body, signature };
}
