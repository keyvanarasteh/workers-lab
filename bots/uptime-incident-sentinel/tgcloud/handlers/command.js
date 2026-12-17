export function parseAdminIds(raw) {
  if (!raw) return new Set();
  return new Set(
    String(raw)
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
  );
}

export function isAdmin(userId, env = {}) {
  const admins = parseAdminIds(env.TGCLOUD_ADMIN_IDS || env.ADMIN_IDS);
  if (admins.size === 0) return false;
  return admins.has(String(userId ?? ""));
}

export function handleTgcloudCommand(text, senderId, store, env = {}) {
  const trimmed = String(text ?? "").trim();
  const parts = trimmed.split(/\s+/);
  const cmd = (parts[0] ?? "").toLowerCase();
  const userKey = String(senderId ?? "");

  if (cmd === "/privacy") {
    return "tgcloud gizlilik: Yalnızca tgcloud_incidents ve tgcloud_checks kayıtları tutulur. Verilerinizi silmek için /forget kullanabilirsiniz.";
  }

  if (cmd === "/forget") {
    const removed = store && typeof store.clearUserData === "function"
      ? store.clearUserData(userKey)
      : 0;
    return `tgcloud veri silme tamamlandı: ${removed} kayıt temizlendi.`;
  }

  if (cmd === "/incident" || cmd === "/ack" || cmd === "/resolve") {
    if (!isAdmin(senderId, env)) {
      return "Yetkisiz: tgcloud yönetim komutları yalnızca yöneticilere açıktır.";
    }
  }

  if (cmd === "/incident") {
    const id = `tgc-${Date.now()}`;
    const severity = (parts[1] ?? "sev2").toLowerCase();
    const targetId = parts[2] ?? "default-target";
    const title = parts.slice(3).join(" ").trim() || `Olay: ${targetId}`;

    if (store && store.incidents) {
      store.incidents.set(id, {
        id,
        targetId,
        title,
        severity,
        state: "open",
        assignedTo: userKey || null,
        userKey,
      });
    }
    return `tgcloud olay açıldı: ${id} (${severity}, ${targetId})`;
  }

  if (cmd === "/ack") {
    const id = parts[1] ?? "";
    const existing = store?.incidents?.get(id);
    if (!existing) return `tgcloud olay bulunamadı: ${id}`;
    existing.state = "acknowledged";
    existing.assignedTo = userKey || existing.assignedTo;
    return `tgcloud olay onaylandı: ${id}`;
  }

  if (cmd === "/resolve") {
    const id = parts[1] ?? "";
    const existing = store?.incidents?.get(id);
    if (!existing) return `tgcloud olay bulunamadı: ${id}`;
    existing.state = "resolved";
    return `tgcloud olay kapatıldı: ${id}`;
  }

  return "Kullanılabilir tgcloud komutları: /privacy, /forget, /incident, /ack, /resolve";
}
