# sinkhound-grok

Agent SDK project (`@grok/agent-sdk`). This file is for coding agents
editing the project. The served agent's prompt is `bot/instructions.md`.

## Loop

```bash
npx @grok/agent-sdk validate --dir .
npx @grok/agent-sdk info --dir . --json
npx @grok/agent-sdk run --dir . --message "..."
npx @grok/agent-sdk eval --dir .
npm run check
```

Run the CLI under Node, never Bun.

## Layout

- `bot/instructions.md` is the always-on Sinkhound audit protocol.
- `bot/skills/` holds scoped procedures (crypto inventory, auth matrix, deep pass).
- `bot/tools/post_findings.ts` posts structured PR review findings (GitHub sessions only).
- `bot/lib/` is shared code. Never discovered.
- `evals/` is filesystem evals (`evals/evals.config.ts` required).

## Do not

- Grow host TypeScript for formatting, classification, or reply composition.
  That stays in instructions/skills. Host code owns auth, idempotency,
  evidence seeding, and side-effect gates.
- Add npm deps on a first cut. Stick to what `@grok/agent-sdk` already ships.
- Grant shell or edit tools. Sinkhound is read-only by design.
- Point `serve` at a parent folder during bring-up. It mounts every sibling.

## Pointers

- Package loop: `node_modules/@grok/agent-sdk/AGENTS.md`
- Skills: `node_modules/@grok/agent-sdk/skills/`
- Docs: `npx @grok/agent-sdk docs`
