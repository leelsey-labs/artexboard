# artexboard

A Django control and reporting layer over [ARTEX](https://github.com/baarai/artex). It drives ARTEX through its HTTP API with versioned check profiles, copies each run's results into its database, and turns them into reports and a searchable history. Every write goes through a version gate and is recorded in a hash-chained audit log first. Operators work in the board's own pages; each change records the signed-in user. The Django admin keeps accounts only.

ARTEX is used unmodified and pinned to a version. artexboard never imports its code. The design background (API behaviour, data model, gaps) lives in the sibling `artex-research` repository, mainly `analysis/20-artex-board-integration.md` and `analysis/spec/artex-board-control.openapi.yaml`.

## What it does

- **Runs**: renders a check profile, records the run, creates the ARTEX task exactly once and registers its scope. A reply lost to a timeout or crash is reconciled by looking the task up by its unique name, not by creating another.
- **Ingest**: copies task state, the live view, goals, `ask_operator` questions, findings (every revision), retests and evidence exports into the database.
- **Operation**: approvals (one by one or in bulk, each pinned to the input shown), operator answers, pause/resume, time extension and stop, all audited.
- **Findings work**: retest, deepen or change a finding's status in ARTEX, see its lineage across runs, set fix dates and follow an engagement's trend run by run.
- **Run controls**: logins for the target, coverage with audited waivers (incomplete coverage blocks a final report) and a token budget per check profile that the daemon enforces by pausing the task.
- **Console**: everything ARTEX's own interface offers — tasks, sessions and chat, approval rules and the judge, traffic and replay, assets and companies, the workspace, LLM and command records, agents, tools, MCP servers, skills, notifications, chat bridges, settings, conversations and token use — read live from ARTEX and changed through the same version gate and audit log.
- **Reports**: Markdown, HTML and JSON from a fixed data snapshot, with an executive summary, engagement details, coverage, overdue fixes and recorded traffic (HAR), a choice of template, a print layout, a quality gate for final reports, human triage (CVSS v3.1, CWE, OWASP, category) and comparison with an earlier run.
- **Search**: BM25 over past findings of one engagement, with a context mode for language models.
- **Scheduler**: cron schedules, a daemon that keeps runs synced, and Prometheus metrics for loopback clients or staff.
- **LLM settings**: ARTEX's LLM profiles, read live from ARTEX: add, change, test, activate and delete them, turn failover on or off and clear a failing profile. A check profile can pin the LLMs its runs use, and each run shows the model in use and its token use by model.
- **Contract check**: compares live ARTEX responses with the spec before a new ARTEX version is allowed.
- **Sign-in**: password or OpenID Connect single sign-on, then an authenticator app (TOTP) with single-use recovery codes; lockout after repeated failures; password reset by email; an account security page with recent sign-in activity.

## Safety behaviour

- **No auto-approval.** Every task is created with `turbo: false` and `target_gate: true`. A profile that omits either, or sets it otherwise, is rejected. ARTEX itself turns auto-approval on when `turbo` is omitted. A sync that sees either changed in ARTEX reports it and blocks a final report.
- **Time limit required, and kept by the board.** Every profile needs `timeout_seconds > 0`. In ARTEX, 0 means no limit, and ARTEX lets anyone remove a running task's limit without reporting it. So the board keeps its own: the profile's limit plus extensions made here, counted like ARTEX's in running time only, from the first sync that sees the task running (time the board sees it paused is given back, so a pause shorter than a sync interval may go uncounted). Five minutes past it, the daemon pauses the task once and *Waiting on you* shows it; resuming it is an audited choice. A pause whose reply is lost counts as made, so it is not sent again. A task ARTEX revives keeps its budget (a timed-out one starts a new one, as in ARTEX), the time it sat ended is not counted, and the daemon syncs it back and can pause it again. When someone has removed ARTEX's own limit, *Extend* moves only the board's.
- **Goal checked before sending.** The goal must be at least 80 bytes and name the target, mirroring ARTEX's own goal check.
- **Version gate on writes.** Writes to ARTEX are refused unless the server version is on the allowed list (*ARTEX connection*, or `ARTEXBOARD_ALLOWED_VERSIONS` until an address is saved there). Reads (`sync`, `contract`) work without it.
- **Audit before action.** Every write, triage and final report is recorded as an attempt and then its outcome. If the audit log cannot be written, the action does not run. Entries are hash-chained; `manage.py verify_audit_log` detects edited, removed, reordered or torn lines. ARTEX records every API decision under its single `ARTEX` account, so this log (with the signed-in user as actor) is the only record of who acted.
- **Approvals pin what was approved.** Deciding looks the approval up first, refuses it if its input changed since it was shown, and records its tool, task and the SHA-256 of the exact input. An id that is no longer pending is refused.
- **Engagement separation.** Every run belongs to one engagement. Search never crosses engagements and a report refuses a baseline from another one.
- **LLM keys stay in ARTEX.** An API key typed on the LLM page goes straight to ARTEX, which stores it encrypted; artexboard keeps no copy and shows only ARTEX's hint (the last four characters). It is kept out of the database, the session, the audit log (which records only whether a key was replaced) and error reports, and removed from any ARTEX error that quotes it. Saving a profile sends back every field ARTEX reported, so a proxy, custom headers, prices or retry overrides set in ARTEX are kept.
- **Failover crosses providers.** With failover on, ARTEX moves a task to the next profile when a provider fails or refuses on safety or content grounds, so a refused request can reach another provider. A check profile that pins its LLMs keeps its runs on those providers while *Also from pinned profiles* stays off. A pinned name ARTEX does not have stops the run before its task is created.
- **Loosening a guardrail asks twice.** Turning turbo on or the target gate off, always-allow, a judge that allows on failure or timeout, removing tools from approval, deleting a time limit, target-gate exemptions, allow rules and rule timeouts that allow, an ungated conversation, enabling a chat bridge, an agent's interactive shell or web search, and company scope outside every open engagement need `console.weaken_guardrail`, a written reason and the user's password, and are recorded as `guardrail.*`. The same change that tightens goes through directly.
- **Raw data is a separate right.** Raw traffic, LLM prompts and replies, workspace files and HAR captures need `console.view_raw`, and every reading or download is recorded as `raw.*`. Stored asset logins are always masked. Replay (`console.replay_traffic`) is sent only to hosts an open, authorised engagement covers; workspace changes need `console.write_workspace`. ARTEX's own secrets (API keys, proxy passwords, tokens) stay write-only.
- **Roles.** Django permissions: `start_run`, `control_run`, `decide_approval`, `answer_question`, `publish_report`, `manage_llm`, `manage_connection`, plus the model view/change permissions (finding triage needs `change_finding`). The console adds `view_console`, `manage_tasks`, `use_chat`, `manage_intercept`, `manage_traffic`, `manage_assets`, `manage_system`, `view_raw`, `replay_traffic`, `write_workspace` and `weaken_guardrail`. Give viewers only the view permissions.
- **Untrusted text stays inert.** Everything ARTEX reports was written from target-controlled data. The pages and terminal output escape it and strip control and bidi characters; Markdown puts it in code spans and fences longer than any backtick run inside; HTML escapes it and carries a strict Content-Security-Policy; search context wraps it in blocks marked with a random nonce.
- **One writer per run.** Submission and answers take a short per-run lease instead of holding a database lock while ARTEX responds, so other work is never blocked. A second writer is refused at once; a crashed holder's lease expires after ten minutes.
- **Session handling.** Redirects are never followed, so the session token cannot leave the configured origin. Plain `http` is accepted only for loopback addresses unless you opt in explicitly.
- **Two-step sign-in.** An authenticator app is required by default (`ARTEXBOARD_REQUIRE_2FA`): a user without one sets it up before the first sign-in completes, and a session that signed in without a second factor is signed out. Nobody is signed in until the last step passes, each step can be reached only from the one before, and the session key changes after the first. A code works once, and recovery codes are stored only as hashes. Setting up, replacing or turning off an authenticator, new recovery codes and an administrator's reset sign the user's other sessions out.
- **Lockout.** Five failures within 15 minutes lock that account from that address; an address, or an account across addresses, gets four times as many. Codes, re-confirmation and reset requests are limited the same way. Behind a proxy (`ARTEXBOARD_BEHIND_PROXY=true`) the address is the one the proxy appended to `X-Forwarded-For`; clients whose address cannot be read share one count, and an IPv6 address counts as its /64. Each attempt is counted before its password or code is checked, so attempts sent at once cannot get past the limit. While locked out, a password or code is not checked at all, including on the account pages and the password change, and each refused attempt is recorded in the audit log. *Failed sign-ins* in the Django admin lists current failures; deleting them lifts a lockout.
- **Sign-ins are audited.** Sign-ins, refusals, sign-outs, password changes and resets, authenticator changes and admin changes to users and groups go to the audit log. A sign-in or account change that cannot be recorded does not happen.
- **Single sign-on.** OpenID Connect with the authorisation code flow, PKCE, state and nonce. ID tokens must be RS256-signed by a key from the provider's JWKS and name this client; other algorithms are refused. A provider account is matched to an existing staff user once, by `ARTEXBOARD_OIDC_USERNAME_CLAIM` (`email` must be verified by the provider), and by its subject after that; accounts are never created, and an account already linked at the provider is not linked again (*Unlink single sign-on* in Users clears it). A provider that reports `mfa`, or methods of two different kinds, in `amr` counts as the second step; otherwise the local authenticator is still asked for. Use a single-tenant issuer and a claim users cannot change themselves.
- **Content Security Policy.** Pages allow scripts, styles and images from this site only, with no inline code, and cannot be framed.

## Requirements

- Python 3.12 or later (tested with 3.15)
- A reachable ARTEX at a pinned version

## Setup

```sh
python3 -m venv venv
venv/bin/pip install --require-hashes -r requirements.txt
cp .env.example .env
chmod 600 .env
```

Edit `.env`: set `ARTEXBOARD_SECRET_KEY`. Connect ARTEX after signing in, under *ARTEX connection* (`ARTEXBOARD_ARTEX_URL`, `_PASSWORD` and `ARTEXBOARD_ALLOWED_VERSIONS` still work until an address is saved there). On a development machine also set `ARTEXBOARD_DEBUG=true`; otherwise HTTPS is enforced and `runserver` redirects to it. Settings read `.env` from the project folder, and variables already set in the environment take precedence.

```sh
venv/bin/python manage.py migrate
venv/bin/python manage.py loaddata web-api-baseline   # example check profile
venv/bin/python manage.py createsuperuser
venv/bin/python manage.py doctor                      # ARTEX connection, version, gate, audit chain
venv/bin/python manage.py runserver                   # http://127.0.0.1:8000/
```

At the first sign-in, artexboard asks for an authenticator app (any TOTP app) and shows ten recovery codes once.

Optional sign-in settings in `.env`:

- **Single sign-on**: `ARTEXBOARD_OIDC_ISSUER`, `ARTEXBOARD_OIDC_CLIENT_ID`, `ARTEXBOARD_OIDC_CLIENT_SECRET` and, for the button, `ARTEXBOARD_OIDC_NAME`. Register `https://<host>/login/sso/callback/` as the redirect URI and sign ID tokens with RS256. `ARTEXBOARD_PASSWORD_LOGIN=false` then turns password sign-in off.
- **Password reset by email**: `ARTEXBOARD_EMAIL_HOST` (or `console` to print messages during development), `ARTEXBOARD_EMAIL_PORT`, `ARTEXBOARD_EMAIL_USER`, `ARTEXBOARD_EMAIL_PASSWORD`, `ARTEXBOARD_EMAIL_SECURITY` (`starttls`, `tls` or `none`) and `ARTEXBOARD_EMAIL_FROM`. A reset sets only the password; the authenticator is still needed.
- **Notifications by email**: `ARTEXBOARD_NOTIFY_EMAILS` (comma-separated, needs the email settings above) and `ARTEXBOARD_SITE_URL` (the address the board is served at, for links). The daemon emails these addresses when something new joins *Waiting on you*, or more tool calls are held for a run, once per item. Only the kind of item, the run, the engagement and a link go out: questions and tool inputs were written from target output and stay on the board.

In production, run `venv/bin/python manage.py collectstatic`, then `venv/bin/gunicorn config.wsgi` behind a TLS proxy with `ARTEXBOARD_DEBUG=false`, `ARTEXBOARD_ALLOWED_HOSTS`, `ARTEXBOARD_HTTPS=true` and, if the proxy sets `X-Forwarded-Proto` and appends the client address to `X-Forwarded-For`, `ARTEXBOARD_BEHIND_PROXY=true`. Run `manage.py daemon` as a separate service: [deploy/systemd](deploy/systemd) has units that restart it, and email `ARTEXBOARD_NOTIFY_EMAILS` once systemd stops restarting it (copy both to `/etc/systemd/system`, change the paths and user, then `systemctl enable --now artexboard-daemon`). A daemon that hangs instead of exiting shows on the overview after five minutes; to be told, alert on `time() - artex_board_last_tick_timestamp_seconds > 300` from `/metrics`.

## Usage

Sign in at `/login/`. Every page needs an active staff account; the menu shows the sections the account's permissions allow, and the theme switch (light, dark or the system's) is kept per browser.

- **Overview** (`/`, keeps itself up to date every 30 seconds): *Waiting on you* lists what needs a person, most urgent first (a stopped daemon, writes to ARTEX paused for five minutes, broken guardrails, passed time limits, unresolved submissions, scheduled runs ARTEX refused, ended runs whose results could not be collected, held tool calls, questions, skipped schedule slots, runs ready to report), each with its action. Items about a schedule clear when its next slot starts a run. Below it: runs in progress, daemon and version-gate health, and recent audited activity. It reads the database only, so it stays fast when ARTEX is slow.
- **Runs** (`/runs/`): *Start a run*, *Approvals*, filters, bulk actions (sync, finish submission, pause, resume). Each run's page has its actions (sync, finish submission, pause or resume, extend, stop, publish), the tool calls held for its task with *Allow* and *Deny*, findings by severity, questions, goals, reports and scope; pausing or resuming syncs the run so the page shows its new state. The run and approvals pages check themselves every 30 seconds and offer a reload when what they show has changed, rather than moving their buttons.
- **Questions** (`/questions/`): answer an open `ask_operator` question. Only a hash and the length of the answer are kept.
- **Findings** (`/findings/`): revisions, evidence packages with verification status, and *Triage* (CVSS v3.1 vector, CWE, OWASP, exclusion, note).
- **Console** (`/console/`): ARTEX's own state and settings, read live, with token use per profile and per day. *Tasks* (batch control, settings, goals, scope, rules, intents, archives, sessions with a polled transcript and chat), *Approvals* (rules, judge, tools, exemptions, asset blocklist, history), *Conversations*, *Data* (traffic and replay, traffic rules and hooks, assets, companies, workspace, commands, LLM records, ARTEX's log) and *System* (agents and triggers, tools, MCP, skills, notifications and deliveries, chat bridges, proxy pool, task templates, settings, ScopeSentry sync, shared browser status). A task that belongs to a run is changed only within its engagement and cannot be renamed or deleted here.
- **Reports** (`/reports/`): download links and a *Print view* of the HTML report (print it from the browser to save a PDF); files are checked against their recorded SHA-256 before they are served or shown. *Templates* (needs `publish_report`) adds, edits, uploads, checks and deletes report templates, and previews one against a run's current data without writing anything (needs `view_run` as well). Saving and deleting a template are audited.
- **LLM profiles** (`/llm/`): the profiles in failover order with their health, *Test* (one short request, billed by the provider), *Make active*, *Clear failures*, *Change*, *Delete* and the failover switches. Needs `view_profile` to read and `manage_llm` to change. Proxies and custom headers are still set in ARTEX.
- **ARTEX connection** (`/artex/`): the address, whether ARTEX has a password and the board has it, and the allowed versions. *Set up ARTEX* takes the one-time setup token from a new ARTEX's log (`docker compose logs artex | grep "Setup token"`) and sets its password, one the board makes unless you enter your own. *Allow* a running version only after its responses match the board's spec. The password is kept in `data/artex-secret.json` (mode 600, never in the database or the audit log) and is only sent to the address it was saved for; a new address needs the password again (enter it with the address) and starts with no allowed versions. Needs `view_connection` to read and `manage_connection` to change. Starting ARTEX stays on its host.
- **Check profiles** (`/profiles/`) and **Schedules** (`/schedules/`): a profile version that has run stays as it ran; *New version* copies it to change. Changing a schedule, or a profile a schedule uses, also needs `start_run`. Both are audited.
- **Search** (`/search/`): findings of one engagement, with a context mode for language models.
- **Account security** (`/account/`, the name in the header): authenticator, recovery codes, password, single sign-on link and recent sign-in activity, including refused attempts against your username. Replacing the authenticator or making new recovery codes asks for your current password.
- **Admin** (`/admin/`, for users who may manage accounts): users and groups, failed sign-ins, two-step status per user, *Reset two-step verification* for a lost phone and *Unlink single sign-on*.

Management commands:

```sh
venv/bin/python manage.py run web-api-baseline --url https://app.example.test --root-domain example.test --engagement acme-2026
venv/bin/python manage.py submit <run-key>       # finish an interrupted submission
venv/bin/python manage.py sync [<run-key> ...]   # read-only
venv/bin/python manage.py daemon                 # schedules, resumed submissions, syncs, emails; --once for one loop
venv/bin/python manage.py notify_stopped         # email that the daemon has stopped (run by its service)
venv/bin/python manage.py contract [--task 42]   # compare live responses with the spec
venv/bin/python manage.py verify_audit_log
venv/bin/python manage.py doctor
venv/bin/python manage.py reset_two_factor <username>   # lost phone, when no administrator can sign in
```

Commands record `ARTEXBOARD_ACTOR` (default `$USER`) or `--actor` as the actor. Metrics are at `/metrics`.

## Check profiles

Text fields are Django templates over the target: `{{ base_url }}`, `{{ hosts|join:", " }}`, `{{ run_key }}`, `{{ profile_id }}`, `{{ profile_version }}`, and `{{ root_domain }}` / `{{ engagement_id }}` when the run has them. Referring to a field the run does not have is an error. `intercept_rules` are task-level asset rules; `scope` rows are registered after creation as operator-approved scope, and sandbox egress opens only for these. `llm_profiles` lists ARTEX LLM profile names in the order to try them; they are looked up when a run starts, and an empty list leaves the run on ARTEX's active profile. See [runs/fixtures/web-api-baseline.json](runs/fixtures/web-api-baseline.json).

## Schedules

A schedule runs one profile against one target on a five-field cron expression in its time zone. When the clocks go forward, a time they skip runs once as they change (01:30 in London runs at 02:00 BST); when they go back, a repeated time runs once. Each slot maps to a fixed run key, so a restarted daemon never submits a slot twice. A slot later than the grace period, or one that would overlap the schedule's previous run while its ARTEX task is still going, is skipped and counted. A run whose task has ended but whose results could not all be collected does not block the next slot; after 30 minutes it is listed under *Waiting on you*. A slot whose run cannot be started (a pinned LLM ARTEX no longer has, ARTEX unreachable, a profile that does not render) makes no run either, and is listed under *Waiting on you*.

## Report templates

Every report uses the built-in template in [reports/report_templates](reports/report_templates): Markdown and HTML as Django templates, plus JSON of the same data. When editing it, remember that HTML is always autoescaped (`|safe`, `|safeseq` and `{% autoescape %}` are refused), that untrusted text in Markdown must go through `code` (inline) or `fenced` (block), and that a variable the report data does not have is an error, not an empty string. The renderer also accepts another template directory (`template.json` with `{"id": ..., "version": ...}`, `report.md`, `report.html`) through `reports.publish.publish(template_dir=...)`. Templates in `data/report_templates/<name>/`, written there or under *Reports*, *Templates*, are offered on the publish page. ARTEX names each finding's class in free text. *Reports*, *Templates*, *Classification* holds the keyword rules that suggest CWE ids, OWASP ids and a category for it, and the list of categories (built in: the OWASP Top 10 2021; saved to `data/classification.json`, audited). Triage sets or overrides the category. A template gets `f.category` and `f.category_source` per finding and `categories`, the findings grouped in the configured order with *Uncategorised* last. ARTEX's reporter agent writes each finding's report under fixed headings (Overview, Impact, Measured impact, Affected scope, Reproduction steps, Evidence, PoC, Root cause analysis, Remediation; its prompt is under *Console*, *System*, *Agents*). A template gets them in order as `f.sections` and by name as `f.part.overview`, `f.part.impact`, `f.part.measured_impact`, `f.part.affected_scope`, `f.part.reproduction`, `f.part.evidence`, `f.part.poc`, `f.part.root_cause` and `f.part.remediation` (empty when missing), so it can, for example, gather every remediation into one table. A final report needs every finding's report to have the sections in `ARTEXBOARD_REPORT_REQUIRED_SECTIONS` (by default evidence, reproduction and remediation). Templates may not use `include` or `extends`; *Check* and *Save* also render the template with the newest run's data, so a refused filter or a variable the data lacks is caught there; a template that relies on data only some runs have (a baseline, for example) should still be previewed with the run it is for.

## Data layout

```
data/
  db.sqlite3                      runs, findings, questions, profiles, schedules, reports
  audit.jsonl                     hash-chained audit log
  daemon-state.json               daemon gate state and counters for /metrics
  notified.json                   what was waiting at the last notification
  evidence/<sha256>.zip           evidence packages, content-addressed
  evidence/<sha256>.har           recorded traffic captures, content-addressed
  report_templates/<name>/        extra report templates
  classification.json             classification rules and categories, when changed from the built-in ones
  reports/<run-key>/<report-id>/  rendered reports and manifest
```

Files are private to the user (`0600`, directories `0700`) and written atomically.

## Not built, by design

- **PDF and DOCX.** Print the report's print view to PDF; no external renderer is bundled.
- **Embeddings and a vector database.** Search is lexical (BM25) and needs no model provider or database.
- **Server-sent events.** Ingest and the console's transcripts poll with an activity cursor, which survives restarts.
- **Driving the shared browser.** The console shows its status only.

## Layout

```
config/      settings, URLs, environment loading, admin site (accounts only)
core/        page access, layout, styles and scripts (after SEABoard), badges and times, text sanitising, outbound HTTP
audit/       hash-chained audit log
accounts/    sign-in: two-step verification, lockout, single sign-on, password reset, account security
artex/       ARTEX client, contract check and spec (contract.json), fake server for tests
runs/        profiles, runs, findings, questions; services (submit, sync, control); their pages
reports/     CVSS, classification, snapshot, quality gate, rendering, publishing, downloads
search/      BM25 search and the search page
scheduler/   cron, schedules, daemon, metrics, notifications
deploy/      systemd units for the daemon
llm/         ARTEX LLM profiles and failover (no tables of its own)
engagements/ engagements, authorisation, scope policy and trends
console/     ARTEX's own features: tasks, approvals, data, system and conversations, read live
```

`artex/contract.json` is converted from `artex-research/analysis/spec/artex-board-control.openapi.yaml`; the `llm` paths were added here from the same ARTEX commit.

## Development

```sh
venv/bin/python manage.py check
venv/bin/python manage.py test
```

Tests need only `ARTEXBOARD_SECRET_KEY` (from `.env` or the environment). They run against an in-process fake ARTEX and a fake OpenID provider, so nothing contacts a real server, and give the same result whatever `.env` sets for debugging, HTTPS and sign-in.

## Licence

MIT. See [LICENSE](LICENSE). Third-party licences are in [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
