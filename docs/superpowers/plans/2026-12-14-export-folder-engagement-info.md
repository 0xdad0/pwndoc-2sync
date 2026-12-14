# Export folder + engagement information editor Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Export the report to any folder on disk chosen at export time, and edit the General Information of an engagement from Obsidian (pull, popup, push).

**Architecture:** Single-file plugin (`main.js`), pure helpers exported through `module.exports.__test` and covered by `test/pure.test.js` (`node --test test/`). UI (modals, commands) is not unit-tested. Writes to PwnDoc go through the existing audit state guard (`assertEditable`, `AuditLockedError`, force-confirm).

**Tech Stack:** Obsidian plugin API, Node `fs`, `@electron/remote` (dialog), `node:test`.

**Spec:** `docs/superpowers/specs/2026-12-14-export-folder-engagement-info-design.md`

## Global Constraints

- Desktop only plugin; `minAppVersion` stays `1.11.5`; no new dependencies.
- Dates are `YYYY-MM-DD` (`DATE_RE`), end date not before start date (same messages as `createAudit`).
- Notices are prefixed `PwnDoc 2Sync: `. Report text is English.
- Push sends only the fields that changed, to `PUT /api/audits/:id/general`.
- `reportsFolder` setting is removed (UI, default, README, TECHNICAL.md); `lastExportDir` replaces it.
- No commits unless the user asks; the commit steps below are conditional on that.

## Review Focus

- Dialog cancelled: export aborts silently, nothing written, no error modal.
- `@electron/remote` missing or throwing: falls back to an absolute-path prompt, never crashes the command.
- Export directory does not exist yet (typed path): it is created (`recursive`).
- Popup opened and *Push* pressed with no change: no PUT, notice says nothing changed.
- Locked audit (state not EDIT): force-confirm, same flow as `chooseAuditTemplate`.
- Client chosen that belongs to another company than the selected one (or company changed while client stays): form must not push an inconsistent pair.

---

### Task 1: Confirm the PwnDoc API shapes (DONE, see `docs/superpowers/spikes/pwndoc-api-formats.md`)

Outcome: scope is dropped from the popup and from Tasks 2 and 4; company/client are pushed as `{ _id, name }` / `{ _id, email }`; a blank company or client in the form means unchanged; clients may be an empty list and may lack `company`.

Original steps, kept for the record:

**Files:**
- Modify: `docs/superpowers/spikes/pwndoc-api-formats.md` (append a "General information write" section)

**Interfaces:**
- Produces: the confirmed shapes of `GET /api/companies`, `GET /api/clients`, `audit.company`, `audit.client`, `audit.scope`, and the body `PUT /api/audits/:id/general` accepts for them. Tasks 2 and 4 depend on these.

- [ ] **Step 1: Ask the user to run, in the Obsidian dev console (Ctrl+Shift+I) with the plugin enabled, and paste the output (redact names if needed):**

```js
const p = app.plugins.plugins['pwndoc-importer'];
const a = (await p.api('GET', '/api/audits'))[0]._id;
console.log(JSON.stringify({
  companies: (await p.api('GET', '/api/companies')).slice(0, 2),
  clients: (await p.api('GET', '/api/clients')).slice(0, 2),
  audit: (({ company, client, scope, date, date_start, date_end, location }) => ({ company, client, scope, date, date_start, date_end, location }))(await p.api('GET', `/api/audits/${a}`)),
}, null, 1));
```

- [ ] **Step 2: Record in the spike doc** the shapes, and resolve these decisions, writing each as one line:
  - Company/client are sent to `/general` as bare ids (`company: '<id>'`, `client: '<id>'`) or as objects. Use what the audit GET returns as the id source (`x._id ?? x`).
  - Whether a client carries its company (`client.company._id`). If yes, the popup filters clients by the chosen company; if not, it lists all clients.
  - Shape of `scope`. If it is an array of `{ name, ... }` objects accepted by `/general`, the popup edits the names one per line and keeps existing entries (matched by name) untouched. If `/general` does not take `scope`, **drop scope from the popup and from Tasks 2 and 4** and tell the user.

- [ ] **Step 3 (verification):** the spike doc names the three decisions above; Tasks 2 and 4 below are adjusted if scope is dropped.

---

### Task 2: Pure diff and push of the General Information

**Files:**
- Modify: `main.js` (next to `createAudit`, around line 1434; extend `module.exports.__test` at line ~4300)
- Test: `test/pure.test.js` (append after the `missingGeneralFields` tests)

**Interfaces:**
- Consumes: `assertEditable(audit, force)`, `AuditLockedError`, `DATE_RE`, `isBlankValue`.
- Produces:
  - `checkDates(dateStart: string, dateEnd: string): void` throws `Error('start date must be YYYY-MM-DD')` style messages exactly as in `createAudit` (`${label} must be YYYY-MM-DD`, `the end date is before the start date`); `createAudit` is changed to call it. Also validates `date` (report date) with label `report date`, via a third optional argument `date`.
  - `generalForm(audit): { company: string, client: string, date: string, date_start: string, date_end: string, location: string }` ids for company/client (`''` if blank), dates as `YYYY-MM-DD` (first 10 chars of the stored value, `''` if blank),
  - `generalPatch(audit, form): object` the subset of `generalForm(audit)` keys whose value differs from `form`; `{}` when nothing changed. A blank company or client in `form` counts as unchanged. Company and client are included together if either changed (so the pair is always consistent).
  - `pushGeneral(ctx, { auditId, form, force, companies = [], clients = [] }): Promise<{ changed: string[] }>` GETs the audit, `assertEditable`, `checkDates` on the merged result (patched fields over current), PUTs the patch to `/api/audits/${auditId}/general` only when non-empty, sending company as `{ _id, name }` and client as `{ _id, email }` looked up by id in `companies` / `clients` (throws `Error('unknown company')` / `Error('unknown client')` if the id is not in the list). `changed` is the patch keys.

- [ ] **Step 1: Write the failing tests** in `test/pure.test.js`:
  - `generalPatch returns only the changed fields`: audit `{ company: {_id:'c1'}, client: {_id:'k1'}, date:'2026-10-01T00:00:00.000Z', date_start:'2026-10-05', date_end:'2026-10-09', location:'Milano' }`; form equal to `generalForm(audit)` gives `{}`; form with `location:'Roma'` gives `{ location: 'Roma' }`; form with `client:'k2'` gives `{ company: 'c1', client: 'k2' }`.
  - `generalForm cuts stored dates to YYYY-MM-DD and tolerates a blank audit` (`generalForm({})` returns empty strings).
  - `checkDates rejects a malformed date and an end before the start` with the exact `createAudit` messages.
  - `pushGeneral sends only the patch, refuses a locked audit, and skips the PUT when nothing changed`: fake `api` recording calls; state `'REVIEW'` without force rejects with `AuditLockedError`, with `force: true` PUTs; unchanged form makes no PUT and returns `{ changed: [] }`.

- [ ] **Step 2: Run** `node --test test/` and confirm the new tests FAIL (functions undefined).

- [ ] **Step 3: Implement** the four functions in `main.js` with the signatures above, refactor `createAudit` to use `checkDates`, add the names to `__test`.

- [ ] **Step 4: Run** `node --test test/`; expected: all tests PASS (the existing `createAudit` tests still pass unchanged).

- [ ] **Step 5: Commit** (only if the user asked): `feat: diff and push the general information of an engagement`

---

### Task 3: Export to any folder on disk

**Files:**
- Modify: `main.js`: `generateReportCommand` (~4112-4133), settings defaults (`reportsFolder`, line ~1690), settings tab (lines ~2236-2240), export list at the end
- Modify: `README.md` (lines 55 and 143), `docs/TECHNICAL.md` (line 49)
- Test: `test/pure.test.js`

**Interfaces:**
- Produces:
  - `saveReport(dir: string, auditName: string, ext: string, buf: Buffer, date = new Date()): string` creates `dir` recursively, writes `reportFileName(auditName, ext, date)` with `fs.writeFileSync`, returns the full path (`path.join`).
  - Plugin method `async pickExportDir(): Promise<string | null>`: tries `require('@electron/remote').dialog.showOpenDialog({ title: 'Export the report to', defaultPath: this.settings.lastExportDir || undefined, properties: ['openDirectory', 'createDirectory'] })` and returns `filePaths[0]`, or `null` when cancelled. If requiring or calling it throws, falls back to `PromptModal(this.app, 'Export folder (absolute path)', this.settings.lastExportDir || 'C:\\Reports\\ClientX', r, 'Export')` (`lastExportDir` as placeholder, since `PromptModal` cannot pre-fill); returns the trimmed string or `null`.
  - Setting `lastExportDir: ''` (default), set after a successful export and persisted with `saveSettings()`.

- [ ] **Step 1: Write the failing test** `saveReport creates the folder, names the file and returns its path`: temp dir from `fs.mkdtempSync(path.join(os.tmpdir(), 'p2s-'))`, target `join(tmp, 'a', 'b')` (does not exist), `saveReport(target, 'Acme: web', 'docx', Buffer.from('DOC'), new Date('2026-10-29T10:00:00Z'))` equals `join(target, 'Acme- web - 2026-10-29.docx')` and the file content is `DOC`.

- [ ] **Step 2: Run** `node --test test/`; expected FAIL (`saveReport` undefined).

- [ ] **Step 3: Implement** `saveReport` and export it through `__test`.

- [ ] **Step 4: Run** `node --test test/`; expected PASS.

- [ ] **Step 5: Rework `generateReportCommand`:** ask for the folder with `pickExportDir()` right after the audit and template are known and before generating (a cancel returns without generating); generate; `saveReport(dir, audit.name, r.ext, r.buf)`; store `lastExportDir`; notice `report saved to ${path} (template: ...)`; open it with `this.app.openWithDefaultApp?.(path)` is vault-relative only, so use `require('electron').shell.openPath(path)` inside a try (ignore failure).

- [ ] **Step 6: Remove `reportsFolder`** from defaults and the settings tab; add `lastExportDir: ''` to defaults; update README line 55 ("asks for the destination folder on disk") and delete the README row 143; replace `reportsFolder` with `lastExportDir` in TECHNICAL.md line 49.

- [ ] **Step 7 (verification):** `node --test test/` passes; `Grep reportsFolder` over the repo returns nothing outside `docs/superpowers/`; manual: run *Generate PwnDoc report* in Obsidian, pick a folder outside the vault, the docx is there; cancel the dialog, nothing is written.

- [ ] **Step 8: Commit** (only if the user asked): `feat: export the report to any folder on disk`

---

### Task 4: Engagement information popup (pull, edit, push)

**Files:**
- Modify: `main.js`: new `EngagementInfoModal` after `NewAuditModal` (~line 2823); `InfoModal` (optional action button); plugin methods near `checkGeneralCommand` (~4097); `cmd(...)` list (~3118); context menu (~3482); `explainReportFailure` (~4084)

**Interfaces:**
- Consumes: `generalForm`, `generalPatch`, `pushGeneral`, `checkDates` (Task 2); the shapes decided in Task 1; `ConfirmModal`, `AuditLockedError`, `this.currentAuditId()`.
- Produces:
  - `class EngagementInfoModal extends Modal` constructor `(app, { audit, companies, clients, form }, onSubmit)`; `onSubmit(form | null)` called once, `null` on close without push (same `done` pattern as `NewAuditModal`). Fields: company and client selects (blank option first; clients filtered by selected company if Task 1 says clients carry one, and the client resets to blank when it no longer belongs to the chosen company), `date`, `date_start`, `date_end` as `<input type="date">`, `location` text. Buttons: *Push to PwnDoc* (`mod-cta`, validates with `checkDates` and shows a Notice on error without closing) and *Cancel*.
  - `InfoModal(app, title, lines, action?)` where `action = { label: string, run: () => void }` adds a button that closes the modal then calls `run`.
  - Plugin method `async editEngagementInfoCommand()`; command id `edit-engagement-info`, name `Edit engagement information (pull, edit, push to PwnDoc)`; context-menu item `Engagement information` (icon `clipboard-edit`) placed before `Report template`.

- [ ] **Step 1: Implement `editEngagementInfoCommand`:** `currentAuditId()`; GET audit, `/api/companies`, `/api/clients` in parallel; open the modal with `form: generalForm(audit)`; on submit compute `generalPatch`; if empty, notice `nothing changed.`; else `pushGeneral` with the same locked-audit handling as `chooseAuditTemplate` (catch `AuditLockedError`, `ConfirmModal` "Enforce this change?", retry with `force: true`); notice lists the changed fields by their `GENERAL_FIELDS` labels. Errors go to `Notice` + `console.error`, as the sibling commands do.

- [ ] **Step 2: Implement `EngagementInfoModal` and the `InfoModal` action,** following `NewAuditModal`'s row/select helpers.

- [ ] **Step 3: Register** the command and the context-menu item; in `explainReportFailure` pass the action `{ label: 'Edit engagement information', run: () => this.editEngagementInfoCommand() }` to the `InfoModal` only when `missing.length` is non-zero; the same for the `checkGeneralCommand` modal when something is missing.

- [ ] **Step 4 (verification):** `node --test test/` passes. Manual in Obsidian against PwnDoc: open the command, the popup is pre-filled; change location only and push, only `location` is PUT (check with debug mode); push again unchanged, notice says nothing changed; pick a client of another company, the pair is pushed together or the client list is filtered; lock the audit (state not EDIT), the force-confirm appears; make an export fail on a missing client and use the button in the failure modal.

- [ ] **Step 5: Commit** (only if the user asked): `feat: edit the general information of an engagement from Obsidian`

---

### Task 5: Docs

**Files:**
- Modify: `README.md` (feature list and commands table: add the engagement information command), `docs/TECHNICAL.md` (one short section: the folder dialog with fallback, `generalPatch` semantics, which fields are pushed)

- [ ] **Step 1:** add a row to the README commands table next to *Generate PwnDoc report* and a bullet under "Engagement and report" in "What it does"; add the TECHNICAL.md section.
- [ ] **Step 2 (verification):** re-read both diffs against the final behavior (scope kept or dropped per Task 1).
- [ ] **Step 3: Commit** (only if the user asked): `docs: export folder and engagement information`
