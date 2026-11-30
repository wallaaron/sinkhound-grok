import { defineAgent } from "@grok/agent-sdk";

export default defineAgent({
  name: "Sinkhound",
  description:
    "Deep, codebase-wide security auditor: source-to-sink tracing, verified findings, file:line fixes, and RSA exposure mapping.",
  model: {
    id: "grok-4.7",
    params: [
      { id: "reasoning_effort", value: "high" },
      { id: "fast", value: "true" },
    ],
  },
  // Read-only harness: no shell, no edits. Audit evidence comes from the
  // session workspace (playground uploads or GitHub channel seeds).
  tools: ["read", "grep", "glob", "ls"],
  local: {
    sandbox: true,
  },
});
