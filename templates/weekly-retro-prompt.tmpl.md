# Gemini Scheduled Task Prompt: Autonomous Engineering Retrospective (L1/L2)

> Setup: Create a weekly (e.g. Sunday 22:00) or daily (23:00) Scheduled Task in Gemini, enable your `local-architect` Skill, and paste one of the templates below.
> Guardrail: L1 documentation and deduplication happen automatically; L2 governance updates (`AGENTS.md` / global Skills) are proposed as `- [ ]` checkboxes and never mutated silently to prevent Rule Drift.

---

## Template A: Weekly Autonomous Retrospective

```text
Use the `local-architect` skill to run my weekly autonomous engineering retrospective and archive it to `{{RETRO_ROOT}}`:

1. Call `GET {{FUNNEL_URL}}/v1/retro/collect?days=7&limit=50` to gather the last 7 days of structured activity (`sessions.db`, `task_jobs.db`, audit stats, Git commits, existing retro notes, and checked rule candidates).
2. Check `existing_retros`. If 1-2 recent `periodic/` notes exist, read their failure and rule-candidate sections via `POST /v1/retro/read` so you do not duplicate already-resolved items and can explicitly flag recurring issues (`[RECURRING >=2x]`).
3. Draft a concise, strictly evidence-based retrospective (never invent commits, jobs, or metrics) with:
   - YAML Frontmatter: `type: retro-weekly`, `title`, `date` (YYYY-MM-DD), `period` (`iso_week`), `tags: [retro/weekly, agent-retro]`
   - `## Key Deliverables & Shipped Work`
   - `## Architecture Decisions & Trade-offs`
   - `## Failures, Root Causes & Recurring Friction` (mark repeats with `[RECURRING >=2x]`)
   - `## L1 Reusable Operational Facts` (short, retrievable facts suitable for agent memory)
   - `## Rule Candidates` (L2 proposals using `- [ ] ` checkboxes; mark `[RECURRING >=2x]` items as high-priority candidates for `AGENTS.md` / Skills, and NEVER edit `AGENTS.md` directly)
   - `## Next Week Priorities` (from active sessions)
   - `## Links` (`[[Retrospectives Index]]`, project links, `[[YYYY-MM-DD]]`)
4. Write the note via `POST /v1/retro/write` to `suggested_periodic_path` (`overwrite: true`). The gateway automatically refreshes `Retrospectives Index.md`.
5. Reply with an executive brief (<= 8 lines): written path, session/job totals, top recurring issue (if any), and whether any `checked_rule_candidates` are ready for promotion.
```

---

## Template B: Daily Lightweight Retrospective

```text
Use `local-architect` to run today's lightweight engineering retrospective:

1. Call `GET {{FUNNEL_URL}}/v1/retro/collect?days=1&limit=30`.
2. If `sessions`, `jobs.total`, and `git_activity` are all empty, reply "No engineering activity today; skipped." and do not write a note.
3. Otherwise summarize today's verified outputs, active blockers, failed-job root causes, and 1-3 `- [ ] ` Rule Candidates, and write to `periodic/YYYY-MM-DD-Daily-Retro.md` via `POST /v1/retro/write` (`type: retro-daily`, linked to `[[Retrospectives Index]]`).
4. Reply with a <= 5 line brief.
```
