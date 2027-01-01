// A telemetry row ID belongs to a single snapshot. The endpoint and Windows
// service name identify the logical service across subsequent collections.
export function serviceLink(agentId: string, name: string) {
  return '/services/inspect?' + new URLSearchParams({ agent_id: agentId, name }).toString()
}
