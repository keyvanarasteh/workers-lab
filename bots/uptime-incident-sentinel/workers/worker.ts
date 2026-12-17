
import {
  getCurrentOnCall,
  type IncidentRecord,
  type IncidentSeverity,
  type IncidentState,
  type MonitoredTarget,
  type OnCallRotation,
} from "./module";

export interface D1PreparedStatementLike {
  bind(...values: unknown[]): D1PreparedStatementLike;
  first<T = Record<string, unknown>>(): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{ results?: T[] }>;
  run(): Promise<unknown>;
}

export interface D1DatabaseLike {
  prepare(query: string): D1PreparedStatementLike;
}

export interface Env {
  DB?: D1DatabaseLike;
  BOT_TOKEN?: string;
  WEBHOOK_SECRET?: string;
  ADMIN_IDS?: string;
  ALLOWED_TARGETS?: string;
}

interface TelegramUpdate {
  message?: {
    chat?: { id?: number | string };
    from?: { id?: number | string };
    text?: string;
  };
}

function parseAdminIds(raw?: string): Set<string> {
  if (!raw) return new Set();
  return new Set(
    raw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
  );
}

function isAdmin(userId: unknown, env: Env): boolean {
  const admins = parseAdminIds(env.ADMIN_IDS);
  if (admins.size === 0) return false;
  return admins.has(String(userId ?? ""));
}

function parseAllowedTargets(raw?: string): MonitoredTarget[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return parsed
        .filter((item) => item && typeof item.id === "string" && typeof item.name === "string")
        .map((item) => ({
          id: String(item.id),
          name: String(item.name),
          url: typeof item.url === "string" ? item.url : undefined,
          lastStatus:
            item.lastStatus === "up" || item.lastStatus === "down"
              ? item.lastStatus
              : "unknown",
        }));
    }
  } catch {
    // Virgülle ayrılmış URL veya hedef listesi
  }
  return raw
    .split(",")
    .map((entry) => entry.trim())
    .filter(Boolean)
    .map((entry, idx) => {
      const isUrl = entry.startsWith("http://") || entry.startsWith("https://");
      return {
        id: `target-${idx + 1}`,
        name: entry,
        url: isUrl ? entry : undefined,
        lastStatus: "unknown" as const,
      };
    });
}

async function ensureSchema(db: D1DatabaseLike): Promise<void> {
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS incidents (
        id TEXT PRIMARY KEY,
        target_id TEXT NOT NULL,
        title TEXT NOT NULL,
        severity TEXT NOT NULL,
        state TEXT NOT NULL,
        assigned_to TEXT
      )`
    )
    .run();

  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS target_checks (
        target_id TEXT PRIMARY KEY,
        last_status TEXT NOT NULL,
        checked_at TEXT NOT NULL
      )`
    )
    .run();
}

async function createIncidentInDb(
  db: D1DatabaseLike,
  record: IncidentRecord
): Promise<IncidentRecord> {
  await ensureSchema(db);
  await db
    .prepare(
      `INSERT INTO incidents (id, target_id, title, severity, state, assigned_to)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6)`
    )
    .bind(
      record.id,
      record.targetId,
      record.title,
      record.severity,
      record.state,
      record.assignedTo
    )
    .run();
  return record;
}

async function updateIncidentStateInDb(
  db: D1DatabaseLike,
  incidentId: string,
  nextState: IncidentState,
  assignedTo?: string | null
): Promise<boolean> {
  await ensureSchema(db);
  const existing = await db
    .prepare(`SELECT id, assigned_to FROM incidents WHERE id = ?1`)
    .bind(incidentId)
    .first<{ id: string; assigned_to: string | null }>();
  if (!existing) return false;

  const finalAssignee =
    assignedTo !== undefined ? assignedTo : existing.assigned_to;

  await db
    .prepare(
      `UPDATE incidents SET state = ?1, assigned_to = ?2 WHERE id = ?3`
    )
    .bind(nextState, finalAssignee, incidentId)
    .run();
  return true;
}

async function forgetUserDataInDb(
  db: D1DatabaseLike,
  senderId: string
): Promise<void> {
  await ensureSchema(db);
  await db
    .prepare(`UPDATE incidents SET assigned_to = NULL WHERE assigned_to = ?1`)
    .bind(senderId)
    .run();
}

async function sendTelegramMessage(
  env: Env,
  chatId: number | string,
  text: string
): Promise<void> {
  if (!env.BOT_TOKEN) return;
  await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/sendMessage`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ chat_id: chatId, text }),
  });
}

export async function handleCommandText(
  text: string,
  senderId: unknown,
  env: Env
): Promise<string> {
  const trimmed = text.trim();
  const parts = trimmed.split(/\s+/);
  const cmd = (parts[0] ?? "").toLowerCase();

  if (cmd === "/privacy") {
    return "Gizlilik bilgisi: Yalnızca olay kayıtları (incidents) ve hedef kontrol durumları (target_checks) tutulur. Kişisel sohbet geçmişi saklanmaz; verilerinizi silmek için /forget komutunu kullanabilirsiniz.";
  }

  if (cmd === "/forget") {
    const userKey = String(senderId ?? "");
    if (env.DB && userKey) {
      await forgetUserDataInDb(env.DB, userKey);
    }
    return "Veri silme talebi işlendi: Size bağlı nöbetçi/atama kayıtları temizlendi.";
  }

  if (cmd === "/incident" || cmd === "/ack" || cmd === "/resolve") {
    if (!isAdmin(senderId, env)) {
      return "Yetkisiz işlem: Yönetim komutları yalnızca yöneticilere açıktır.";
    }
    if (!env.DB) {
      return "D1 veritabanı bağlı değil (DB).";
    }
  }

  if (cmd === "/incident") {
    const severityRaw = (parts[1] ?? "sev2").toLowerCase();
    const severity: IncidentSeverity =
      severityRaw === "sev1" || severityRaw === "sev2" || severityRaw === "sev3"
        ? severityRaw
        : "sev2";
    const targetId = parts[2] ?? "default-target";
    const title = parts.slice(3).join(" ").trim() || `Olay: ${targetId}`;
    const id = `inc-${Date.now()}`;

    const rotation: OnCallRotation = {
      teamName: "sentinel-oncall",
      members: Array.from(parseAdminIds(env.ADMIN_IDS)),
      currentIndex: 0,
    };
    const assignedTo = getCurrentOnCall(rotation);

    const record: IncidentRecord = {
      id,
      targetId,
      title,
      severity,
      state: "open",
      assignedTo,
    };
    await createIncidentInDb(env.DB!, record);
    return `Olay açıldı: ${id} | Hedef: ${targetId} | Önem: ${severity} | Durum: open`;
  }

  if (cmd === "/ack") {
    const incidentId = parts[1] ?? "";
    if (!incidentId) {
      return "Kullanım: /ack <olay_id>";
    }
    const ok = await updateIncidentStateInDb(
      env.DB!,
      incidentId,
      "acknowledged",
      String(senderId ?? "")
    );
    return ok
      ? `Olay onaylandı: ${incidentId} -> acknowledged`
      : `Olay bulunamadı: ${incidentId}`;
  }

  if (cmd === "/resolve") {
    const incidentId = parts[1] ?? "";
    if (!incidentId) {
      return "Kullanım: /resolve <olay_id>";
    }
    const ok = await updateIncidentStateInDb(
      env.DB!,
      incidentId,
      "resolved"
    );
    return ok
      ? `Olay kapatıldı: ${incidentId} -> resolved`
      : `Olay bulunamadı: ${incidentId}`;
  }

  if (cmd === "/status") {
    const targets = parseAllowedTargets(env.ALLOWED_TARGETS);
    return `uptime-incident-sentinel aktif | İzlenen hedef sayısı: ${targets.length}`;
  }

  return "Bilinmeyen komut. Kullanılabilir komutlar: /status, /privacy, /forget, /incident, /ack, /resolve";
}

export async function runScheduledChecks(env: Env): Promise<{ checked: number }> {
  const targets = parseAllowedTargets(env.ALLOWED_TARGETS);
  if (!env.DB || targets.length === 0) {
    return { checked: 0 };
  }

  await ensureSchema(env.DB);
  const now = new Date().toISOString();

  for (const target of targets) {
    let isUp = true;
    if (target.url) {
      try {
        const res = await fetch(target.url, { method: "GET" });
        isUp = res.ok;
      } catch {
        isUp = false;
      }
    }

    const nextStatus = isUp ? "up" : "down";
    await env.DB
      .prepare(
        `INSERT INTO target_checks (target_id, last_status, checked_at)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(target_id) DO UPDATE SET
           last_status = excluded.last_status,
           checked_at = excluded.checked_at`
      )
      .bind(target.id, nextStatus, now)
      .run();

    const autoIncidentId = `auto-${target.id}`;
    if (!isUp) {
      const existing = await env.DB
        .prepare(`SELECT id, state FROM incidents WHERE id = ?1`)
        .bind(autoIncidentId)
        .first<{ id: string; state: string }>();

      if (!existing) {
        await createIncidentInDb(env.DB, {
          id: autoIncidentId,
          targetId: target.id,
          title: `Hedef yanıt vermiyor: ${target.name}`,
          severity: "sev1",
          state: "open",
          assignedTo: null,
        });
      } else if (existing.state === "resolved") {
        await updateIncidentStateInDb(env.DB, autoIncidentId, "open");
      }
    } else {
      await env.DB
        .prepare(
          `UPDATE incidents SET state = 'resolved' WHERE id = ?1 AND state != 'resolved'`
        )
        .bind(autoIncidentId)
        .run();
    }
  }

  return { checked: targets.length };
}

const worker = {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/") {
      return new Response("uptime-incident-sentinel worker active", {
        status: 200,
      });
    }

    if (request.method === "POST") {
      const secretHeader = request.headers.get("x-telegram-bot-api-secret-token");
      if (!env.WEBHOOK_SECRET || secretHeader !== env.WEBHOOK_SECRET) {
        return new Response("Unauthorized webhook secret", { status: 401 });
      }

      let body: TelegramUpdate | null = null;
      try {
        body = (await request.json()) as TelegramUpdate;
      } catch {
        return new Response("Invalid JSON payload", { status: 400 });
      }

      const msgText = body?.message?.text;
      const chatId = body?.message?.chat?.id;
      const senderId = body?.message?.from?.id;

      if (typeof msgText === "string" && chatId !== undefined) {
        const reply = await handleCommandText(msgText, senderId, env);
        await sendTelegramMessage(env, chatId, reply);
      }

      return new Response("ok", { status: 200 });
    }

    return new Response("Not found", { status: 404 });
  },

  async scheduled(_event: unknown, env: Env): Promise<void> {
    await runScheduledChecks(env);
  },
};

export default worker;
