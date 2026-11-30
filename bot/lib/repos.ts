/**
 * GitHub repos Sinkhound watches for pull-request audits.
 * Edit this list (same GitHub owner), then redeploy / restart `agent-sdk dev`.
 * Playground and HTTP sessions ignore this list and audit whatever is in the workspace.
 */
export const REPOS: readonly string[] = ["wallaaron/sinkhound-grok"];

export function watches(fullName: string): boolean {
  return REPOS.some((repo) => repo.toLowerCase() === fullName.toLowerCase());
}
