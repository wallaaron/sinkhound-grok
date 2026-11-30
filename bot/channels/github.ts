import {
  defaultGitHubPullRequestDispatch,
  githubChannel,
} from "@grok/agent-sdk/channels/github";
import { prompt } from "@grok/agent-sdk";
import { REPOS, watches } from "../lib/repos.js";

const MAX_DIFF_CHARS = 150_000;
const MAX_FILE_CHARS = 80_000;
const MAX_SEEDED_FILES = 40;

/**
 * `cursorAccount: true` (not `{ repos }`) keeps local `agent-sdk serve` /
 * playground usable without a Cursor login. PR event ingestion still needs:
 *
 *   agent-sdk serve --dir . --cursor-events --repo owner/name
 *   agent-sdk deploy --dir . --cursor-events-repo owner/name
 *
 * `REPOS` / `watches()` still filter which inbound PRs start a turn.
 */
export default githubChannel({
  cursorAccount: true,
  deliverReplies: false,
  onComment: () => null,
  onPullRequest: (ctx, pr) => {
    if (!watches(ctx.repository.fullName) || pr.draft) {
      return null;
    }
    const dispatch = defaultGitHubPullRequestDispatch(ctx, pr);
    if (dispatch === null) {
      return null;
    }
    return {
      auth: dispatch.auth,
      context: prompt.lines`
        GitHub pull request security audit for ${ctx.repository.fullName}#${pr.number}.
        Read pr/diff.patch and any seeded files under the workspace.
        Trace changed sources and sinks; follow into unchanged callees when needed for proof.
        Call post_findings once. Empty findings means CLEAN.
      `,
      async workspaceFiles() {
        const octokit = await ctx.github.getOctokit();
        const pull = {
          owner: ctx.repository.owner,
          repo: ctx.repository.name,
          pull_number: pr.number,
        };
        const [meta, diff, files] = await Promise.all([
          octokit.rest.pulls.get(pull),
          octokit.rest.pulls.get({ ...pull, mediaType: { format: "diff" } }),
          octokit.rest.pulls.listFiles({ ...pull, per_page: 100 }),
        ]);
        const text = typeof diff.data === "string" ? diff.data : "";
        const changed = files.data
          .filter((f) => f.status !== "removed")
          .slice(0, MAX_SEEDED_FILES);

        const seeded: Record<string, string> = {
          "pr/diff.patch":
            text.length > MAX_DIFF_CHARS
              ? `${text.slice(0, MAX_DIFF_CHARS)}\n…[truncated]\n`
              : text,
          "pr/head.sha": meta.data.head.sha,
          "pr/meta.json": JSON.stringify(
            {
              number: pr.number,
              title: meta.data.title,
              author: meta.data.user?.login ?? null,
              base: meta.data.base.ref,
              head: meta.data.head.ref,
              watchedRepos: REPOS,
              files: files.data.map((f) => ({
                filename: f.filename,
                status: f.status,
                additions: f.additions,
                deletions: f.deletions,
              })),
            },
            null,
            2,
          ),
        };

        const headSha = meta.data.head.sha;
        await Promise.all(
          changed.map(async (f) => {
            try {
              const blob = await octokit.rest.repos.getContent({
                owner: pull.owner,
                repo: pull.repo,
                path: f.filename,
                ref: headSha,
              });
              if (Array.isArray(blob.data) || blob.data.type !== "file") {
                return;
              }
              if (blob.data.encoding === "base64" && blob.data.content) {
                const raw = Buffer.from(blob.data.content, "base64").toString(
                  "utf8",
                );
                const body =
                  raw.length > MAX_FILE_CHARS
                    ? `${raw.slice(0, MAX_FILE_CHARS)}\n…[truncated]\n`
                    : raw;
                seeded[`pr/files/${f.filename}`] = body;
              }
            } catch {
              // Skip binary or inaccessible paths; the diff still covers them.
            }
          }),
        );

        return seeded;
      },
    };
  },
});
