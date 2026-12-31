# SentinelTI project continuity

For ongoing accuracy or usability work, start with [the handoff](docs/HANDOFF.md) and [roadmap](docs/ROADMAP.md). Check the current branch, remote head and working tree before editing. The research branch contains experiments and main deploys automatically.

After each milestone, update the handoff with the decision, evidence, remaining work and next concrete step. Link aggregate results and record which checks actually ran. Keep private inputs, row-level predictions, credentials and experimental models out of Git. Verify restored files against the saved manifests before using them.

For implementation changes run the full backend and frontend checks in the handoff. Note any missing inputs or checks. Keep deployment and experimental results separate.
