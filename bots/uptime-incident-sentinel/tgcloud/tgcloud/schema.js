export const INCIDENT_STATES = ["open", "acknowledged", "resolved"];
export const SEVERITIES = ["sev1", "sev2", "sev3"];

export function createStore() {
  return {
    incidents: new Map(),
    targetChecks: [],
    optOuts: new Set()
  };
}

export function createIncidentRecord(input) {
  const now = new Date().toISOString();
  return {
    id: input.id,
    targetId: input.targetId,
    title: input.title,
    severity: SEVERITIES.includes(input.severity) ? input.severity : "sev2",
    state: "open",
    assignedTo: input.assignedTo || null,
    createdBy: input.createdBy || null,
    createdAt: now,
    updatedAt: now
  };
}
