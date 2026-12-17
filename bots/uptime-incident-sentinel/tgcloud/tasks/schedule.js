export async function runSchedule(env = {}) {
  return {
    ok: true,
    job: "uptime-check",
    checkedAt: new Date().toISOString(),
    hasStore: Boolean(env)
  };
}

export default runSchedule;
