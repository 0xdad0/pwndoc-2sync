# Export to any folder + engagement information editor

Approved in conversation 2026-12-14. Size: small change.

## Intent
- Let the user pick the destination folder of the exported report on every export (any folder on disk, not only the vault).
- Let the user edit the General Information of an engagement from Obsidian: pull from PwnDoc, edit in a popup, push back.

## Goals / non-goals
- Goals: native folder dialog with text-path fallback; popup pre-filled from PwnDoc; push only changed fields; reuse audit state guard.
- Non-goals: local storage of the info, general-section custom fields, template editing (existing command), keeping `reportsFolder`.

## Approaches
Single sensible way, no alternatives worth building:
- Folder: `@electron/remote` `dialog.showOpenDialog`; fallback `PromptModal` with absolute path. `fs.writeFileSync` instead of vault adapter. Setting `lastExportDir` seeds the next dialog. `reportsFolder` setting removed.
- Info: command + context-menu entry "Edit engagement information". Pull `GET /api/audits/:id`, `/api/companies`, `/api/clients`. `EngagementInfoModal` (style of `NewAuditModal`): company, client (dropdowns), date, date_start, date_end (date inputs), location, scope (one entry per line). Push = `PUT /api/audits/:id/general` with changed fields only; date validation as in `createAudit`; `assertEditable` + force-confirm flow. Missing-fields modal on export failure gets a button opening the popup.

## Constraints / open points for the builder
- Verify company/client response shapes and the client-company link against the real API (docs/superpowers/spikes/pwndoc-api-formats.md has nothing on them) before coding the dropdowns.
- Tests: pure `generalPatch(audit, form)` diff + date validation in `test/pure.test.js`. Dialog and modal not unit-tested.
