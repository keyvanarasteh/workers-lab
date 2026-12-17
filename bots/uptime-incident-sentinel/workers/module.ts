export type IncidentState = "open" | "acknowledged" | "resolved";
export type IncidentSeverity = "sev1" | "sev2" | "sev3";

export interface MonitoredTarget {
  id: string;
  name: string;
  url?: string;
  lastStatus: "up" | "down" | "unknown";
}

export interface IncidentRecord {
  id: string;
  targetId: string;
  title: string;
  severity: IncidentSeverity;
  state: IncidentState;
  assignedTo: string | null;
}

export interface OnCallRotation {
  teamName: string;
  members: string[];
  currentIndex: number;
}

export function getCurrentOnCall(rotation: OnCallRotation): string | null {
  if (!rotation.members || rotation.members.length === 0) {
    return null;
  }
  const index =
    ((rotation.currentIndex % rotation.members.length) + rotation.members.length) %
    rotation.members.length;
  return rotation.members[index] ?? null;
}
