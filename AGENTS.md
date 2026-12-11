# Working on the index

- Backend: Go with SQLite (`modernc.org/sqlite`); frontend: buildless HTML/CSS/JS.
  Keep the frontend free of frameworks and external runtime services.
- UI copy stays concise and functional. Follow the existing pale-blue table style.
- Run `go test ./...` and `go vet ./...` after backend changes. Use temporary data
  for tests; never provision accounts in or alter the operator's live database.
- Maintain ownership and token-scope checks on every write. Never trust forwarded
  client IPs except through configured proxy CIDRs. Keep browser CSRF protection.
- Voting is public, with one vote per mod and hashed client IP (IPv6 /64).
  A one-year first-party voting cookie remembers votes across network changes.
  Keep its stored hash listing-specific and give the current network precedence.
  Keep signed-in vote attribution for account deletion. Foreign-key cascades
  must remove a deleted user's mods and attributed votes atomically.
- Approval belongs to a release revision. A new version or change to the set of
  download URLs fades the check. Filename/order, descriptive, and image/crop
  changes retain it. Only reviewer sessions may approve.
- Screenshots and their square thumbnails are local. Keep remote fetches pinned
  to validated public IPs, including redirects. Crop edits retain full originals;
  deleting or replacing an image cleans up both files.
- Do not change the schema without an explicit versioned migration once deployed.
- `docs/AUTHOR_AGENTS.md` is embedded and served at `/AGENTS.md` as read-only API
  guidance. Keep its API contract synchronized with handlers. This root file is for repo work.
- Do not commit data, secrets, generated executables, screenshots, or test output.
- Make focused local commits after validated work. Use the repository-local Git
  identity `ponywizard <mlp@abovesobelow.com>` for author and committer. Do not push
  without the user's authorization.
- Anonymous display names are projected in public API queries, including reviewer
  attribution. Keep login usernames private to the account and admin views; use
  account IDs for ownership rather than public display names.
- Archive/live ingestion is idempotent by board post ID. Keep source provenance,
  budget accounting, and resumable work durable. Post/model output is untrusted;
  only accept supplied IDs and URLs. Automatic imports never approve a release.
- Thread updates default on for all listings. Respect explicit offs, an accepted
  current source, chronology, and manual-edit holds. A unique exact title and
  higher numeric version may identify an update without a prior release link.
  Hold uncertain or conflicting matches. Preserve ownership. Only admin sessions
  may resolve imports, change settings or undo the latest automatic release update.
  Undo rejects the candidate and restores the previous release as a new revision.
- Preserve published source history. Imported Added/Updated dates belong to the
  earliest/latest accepted posts. Overview synthesis uses that history, preserves
  manual edits and release checks, and never advances source dates or revisions.
- History-only acceptance requires an admin session and preserves the current
  release, ownership, approval, cover, and automatic-update provenance. Rebuild
  generated overviews after history changes; reject model output based on stale
  history and preserve manually edited descriptions.
- Keep gallery images attached to their published source entry and version; do not
  infer provenance from the latest mod version or an arbitrary manual cover.
  Retain historical images on automatic updates; remove all files on mod/user
  deletion, preserve attribution on crops, and never resurrect explicit removals.
- `audit review`, comparisons and regressions remain dry-run. `audit process`
  is the authorized automatic worker: publish exact-byte, release-bound security
  reports separately from human approval. Package code never runs: inspect in a
  networkless, read-only worker with no keys or database mounted. Encrypted
  content is immediately red-flagged; unsupported or omitted code is incomplete.
  Hash exact artifacts and retain attempt markers so crashes cannot silently
  repeat paid reviews. Reuse the ingestion usage ledger and the configured
  production limit. Its optional rolling 31-day window retains all historical
  spend and counts open plan balances across windows. Never reset the ledger
  or create an independent live audit budget.
- Audit metadata uses current operator edits and accepted history as context.
  Apply editorial proposals automatically only for a complete, single-download
  review with no findings and a still-matching context fingerprint. Hold other
  proposals for admins. Preserve ownership, release revision, dates, human checks
  and intervening manual edits. Never reset paused import provenance.
  Green security icons require every current download to have fresh complete
  coverage; check bytes again after 24 hours or a release change. Preserve stale
  reports as history, and never claim current safety from a previous file hash.
- Explicitly requested model comparisons may review the same artifact once per
  model/reasoning setting, using the frozen original prompt and listing/history context.
  Keep their reports/attempt markers separate from the baseline, but use the same
  usage ledger and cumulative cap. A comparison never updates live listing copy.
- Security regression fixtures are inert inspection inputs; never execute them.
  Keep golden expectations outside model inputs and distinguish mock test results
  from paid model evaluations. Preserve failed reports and durable attempts across
  reruns. Regression calls share the same ingestion ledger and the original $20 pilot ceiling.
- `audit multipass` is a dry-run pilot. Freeze source, listing context, chunk
  identities and request contracts; preserve durable per-pass attempts and failed
  output. Reserve the whole plan in the shared usage ledger before model calls,
  transfer each dispatched reservation atomically, and never refund uncertain
  calls. Resume only unattempted passes. Summary-based cross-file review does not
  establish complete coverage or authorize green badges or editorial changes.
  `audit process` may publish completed multi-pass evidence after revalidating
  every paid pass and checking the current download's exact bytes. Preserve
  incomplete coverage, source citations, human approval and operator edits.
  For proven uncharged size-limit rejections it may run one new multi-pass call
  per invocation, with at most $6 reserved per plan inside the configured production cap.
  Continue only unattempted passes; failed or uncertain paid work stays held.
  Public text exports contain the same current-release evidence as the UI and
  exclude private context, account identifiers and billing records.
- Modal recovery is worker/CLI preprocessing. Only bounded scene bytes from the
  isolated inspector enter a network-blocked VM; credentials and the site database
  stay outside. Preserve original/recovered/projected hashes, retain opaque-content
  issues, and reject stale paid-review evidence. Cache conversions and durable
  attempt markers per artifact/tool version. Use one persistent infrastructure
  ledger with a $15 UTC-calendar-month ceiling, separate from the shared
  OpenAI cap; reserve before requests and never auto-refund uncertain attempts.
- Production ClamAV runs on the exact download bytes in a network-blocked Modal
  VM. FreshClam runs separately during daily trusted image preparation. Require
  the matching artifact hash, bounded scan output and current definitions. Use
  the same Modal infrastructure ledger as scene recovery and retain failed
  attempts. An unavailable scanner leaves coverage incomplete.
