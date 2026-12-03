# Agent Security Review

The public integration uses `audit process`; pilot review/comparison/regression
commands still do **not** publish reports or change listing copy.

Keep the index compact: put a linked status emoji in `post-header`, beside the
author/version. It opens the mod's **Agent Security Review** disclosure. On the
mod page, use a collapsed `<details>` section near Post history, before the
image gallery. Opening a direct review link expands that disclosure.

| Icon | Label / tooltip meaning |
| --- | --- |
| ✅ | ClamAV found no threat and source review completed with no findings. |
| ⚠️ | Automated review found concerns. Open the report for evidence and coverage. |
| ⏳ | Queued for an automated review. |
| ❓ | Not reviewed, running, incomplete, or an earlier release was reviewed. Explain which in the tooltip. |
| 🚩 | ClamAV detection, encrypted content or a serious security finding. Open the report before downloading. |

Do not say “safe” or “approved.” The existing human approval check stays separate.
Use visible labels inside the disclosure, an accessible name on the index link,
and a tooltip available on keyboard focus as well as hover. Touch users can open
the report. Color must not be the only distinction.

The collapsed summary is only the icon and **Agent Security Review**. Inside:

- Plain-language conclusion and a separate coverage line. Show the worker’s
  public stop reason in the tooltip and report. Downloads with different stops
  show individual reasons inside the disclosure. Findings and incomplete
  coverage can coexist; a warning must not conceal omitted or opaque content.
- Findings with severity, explanation, file/line and quoted evidence; escape all
  model/package text and do not interpret it as HTML or commands.
- Reviewed release, date, model/reasoning, exact artifact SHA-256 and scope.
- ClamAV outcome for those bytes, engine and daily signature database version,
  and the signature for a match. A missing or inconclusive scan blocks green.
- Omitted/unsupported components and the static-review limitation. Recovery of
  scenes does not clear unrelated opaque textures, scripts or native binaries.

Choose the icon from validated results and coverage, not model-written prose:
ClamAV detection, encrypted content or validated high/critical findings → 🚩; other findings → ⚠️;
queued → ⏳; other incomplete/missing/stale coverage → ❓; complete with no findings → ✅.
For multiple downloads, a green release icon requires complete coverage of every
current downloadable artifact. A stale report remains readable but cannot lend a
green icon to a new revision. Same-URL replacements also need a freshly established
artifact hash. A previous serious finding should remain visible as historical,
without asserting that it applies to newly downloaded bytes.

The publication step must persist the exact release/download-to-hash association
and recheck it before attaching a report. Pilot reports and synthetic regression
reports stay private. No database or UI path may turn an unvalidated response,
failed request, or missing report into a successful review.

Editorial metadata is separate from the security verdict. The worker applies
proposals only for complete single-download reviews with no findings and a
matching current-context fingerprint. Other proposals are visible only to admins
inside the disclosure. Intervening manual edits remain intact.
