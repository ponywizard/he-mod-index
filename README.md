# Home: Equestria mod index

Self-hosted community mod directory. Go, SQLite, plain JavaScript/HTML/CSS. Assets
are embedded in one executable. No frontend build step, C compiler, email service,
or external database is required.

## Run

Go 1.25 or newer:

```sh
go build -o he-mod-index .
./he-mod-index admin
./he-mod-index
```

Open <http://localhost:8080>. Data is created in `./data/`. The index starts empty. Public registration/sign-in links are hidden; use
`/login` directly for account access and `/admin` for moderation.

`admin` opens the account wizard. Choose your own username, or press Enter to
accept `admin`, then set the role and password. Password entry is hidden.

## Account management

Create accounts, reset passwords, or change roles interactively:

```sh
./he-mod-index admin
./he-mod-index user
```

Both commands prompt for a username, role, and password. Existing accounts keep
their current role unless you choose a different one. Press Enter at the new
password prompt to keep the password while changing the role; keeping both makes
no changes. New passwords must be 10–128 bytes and are confirmed before saving.
Ctrl+C or EOF cancels without saving the wizard's changes.

`admin` defaults new accounts to the admin role. The general `user` wizard asks
for a username and defaults new accounts to user; `devanon` defaults to reviewer.
Use a separate reviewer account for human release checks; admin sessions manage
listings and imports. Deliver account credentials privately.

The wizard prints the database path. Run it as the service user with the same
`DATA_DIR` as the server. Password or role changes revoke that account's sessions
and upload tokens. Preferences and mod ownership are preserved.

Flags remain available when useful:

```sh
./he-mod-index user --name devanon --role reviewer
./he-mod-index user --help
```

With a terminal, the first command asks for the password. For scripts, supply
`--name` and set `ACCOUNT_PASSWORD` through your secret manager/environment;
passwords are never accepted as command arguments. An omitted `--role` preserves
the existing role. Help exits successfully without opening or creating a database.

Only `admin` and `devanon` are reserved from public registration. All public
registrations receive the ordinary user role. Each installation's operator can
choose their own admin/reviewer usernames in the wizard.

## Behavior

- Public navigation omits registration, sign-in, and anonymous submission links.
  Direct `/login`, `/register`, and the existing account APIs remain available.
  Anonymous vote controls are disabled. Registration requires only a username and password. The first successful
  registration starts a persistent IP cooldown (one hour by default). Login and
  registration attempts are also rate limited. There is no email recovery;
  the operator can reset an account with the local wizard above.
- Account → Settings → Anonymous display name shows `Anonymous` as the author
  on personal listings and reviews, including existing ones. Sign-in uses the
  account username, and admins can see usernames in moderation views.
- Site-managed thread imports get credit from the `author` in an inspected
  download's installed `mod.json` when the current manifests agree, then a
  named source post, then the GitHub repository owner when the listed GitHub
  links agree. Imports without those credits display `Anonymous`. This credit
  comes from the release sources, independently of the host admin's personal
  display setting.
- Registered users add, edit, and remove their own mods. Each mod has 1–20 ordered
  filename/URL download pairs, managed with Add link / Remove in the editor.
  Files live at direct external URLs. Descriptions are plain text. The optional
  game-version field records compatibility.
- Images are optional. Mods without an image show the bundled
  [Home: Equestria icon](https://raw.githubusercontent.com/homedevanon/home-equestria/refs/heads/main/icon.png)
  in the index. Detail pages show only retained thread images, with no placeholder.
  The default is served locally and does not become an upload owned by the mod author.
- Screenshots can be uploaded or imported from a public image URL. Both are
  hosted locally. The editor provides a square thumbnail crop with drag, zoom,
  keyboard, and position controls. Full originals are retained; a separate 256×256
  JPEG thumbnail appears in the first index column.
  Crop changes preserve the full screenshot. Replacing/removing an image or
  deleting its mod/user cleans up both files. PNG/JPEG/GIF input is limited to
  4 MiB, 4,096 pixels per side, and 12 megapixels; GIFs use the first frame.
  URL imports use only public addresses on ports 80/443, check redirects and
  pin DNS resolution, do not use environment proxies, and time out after 12s.
  Image work has a separate concurrency limit from password hashing, so slow
  image requests do not consume login, registration, or password-change slots.
- Thread images appear in a gallery at the bottom of each detail page. Captions
  show the associated announcement's description, version, date, and Desuarchive
  post link. Click an image for the viewer: Previous/Next, arrow keys, Escape to
  close, and an optional four-second slideshow. Slideshows pause when closed,
  navigating away, or hiding the tab. A release without a stated version is
  labeled Unversioned. Manual index covers are not assigned thread provenance.
  Automatic image replacements retain earlier source images. Recropping a cover
  keeps its gallery attribution; explicitly removing/replacing that cover removes
  its gallery entry too. Mod/user deletion removes all retained image pairs.
- Votes are public aggregates, with one up/down/neutral vote per account per mod,
  plus one active vote per IP per mod. A neutral vote removes the vote. Shared
  networks share the IP allowance. Changing IP does not allow a second account
  vote; IP restrictions are abuse friction, not proof of a unique person.
- Only reviewer accounts can give or clear checks. A check is bright green for
  the reviewed release, faded for an older release. Changing the mod version or
  download URL set increments its release revision, including changes to a
  secondary file. Renaming/reordering the same file URLs, descriptive edits,
  and screenshot/crop changes retain checks.
  Release files should use immutable versioned URLs; replacing a remote binary
  at the same URL cannot be detected by the index.
- The first index column is unlabeled and shows only the thumbnail. Description
  starts with the name link and release check, followed by the author in green and
  version information on the same line. The short subject and long description
  appear below. Long heading text uses ellipses, with the full text available on hover.
  Description sorts alphabetically by mod name. Collapsed rows have a fixed height; Show more expands long posts inline
  and Show less restores the compact row. The text filter includes the full post.
  The index shows 10 mods per page, after sorting and filtering the full catalog.
  Numbered page links and First/Previous/Next/Last preserve search and sort in the
  URL. Page changes keep the vertical scroll position where the page height allows.
  Opening a listing and returning keeps the page; changing search or sort starts at page one.
- In **Admin → Merge listings**, choose the current listing to keep and the
  duplicate to retire. The same control on a listing preselects it to keep.
  Preview the names, versions and redirect direction, then confirm. The survivor
  keeps its owner, current release, cover and human approval. The merge moves
  published history and gallery images, recomputes source dates, and schedules
  eligible generated overviews for rebuilding. Votes already on the survivor
  win account or network conflicts. The duplicate’s security reports become
  historical evidence and its URL redirects to the survivor.
- In **Admin → Patch dependencies**, choose the **Patch listing** and its
  **Required base mod**, then select **Add dependency**. The same control on a mod
  page preselects that listing as the patch. The patch shows **Requires** and the
  base shows **Available patch** beside their downloads. Both remain separately
  installable. Use **Reviewed links → Remove link** to unlink them.
- To delete a listing you own, open **Account → My mods → Delete listing**.
  If a thread import credits your username, sign in and select **Claim listing**
  on its page or under **Account → Imports credited to you**. Matching ignores
  letter case and uses the current creator credit. Claiming makes your account
  the owner immediately. Imports credited to Anonymous cannot be claimed.
- Admins can edit/remove any mod and remove other users in the web UI. Removing
  a user cascades through their mods, votes, sessions, and tokens.
  Removing a reviewer clears their visible checks. An admin cannot delete their
  own account through the UI.
- Account → Upload tokens creates one-time-visible, revocable tokens with a
  one-year expiry. They manage only the owner's mod content and images, even
  when the owner is an admin. `/AGENTS.md` serves read-only API instructions.

## Thread imports and RSS

`/feed.xml` serves RSS 2.0 for the 100 latest updated listings. Item GUIDs include
release revision; descriptive edits keep the same GUID. `/api/site` exposes the
current thread URL, also linked in the footer. Imported details link to their
source announcement on 4chan or Desuarchive. Imports never grant release checks.

Back up the live data before upgrading. Start archive hydration in a separate
data directory (no account is needed to stage candidates):

```sh
DATA_DIR=/path/to/staging ./he-mod-index ingest hydrate --env-file .env --budget 5
DATA_DIR=/path/to/staging ./he-mod-index ingest status
```

Hydration searches Desuarchive for `Home: Equestria` subjects from 2026-08-07,
paginates the results, then fetches threads in order. `--start YYYY-MM-DD` changes
the date. `--collect-only` collects without model calls. `--sources DIR` accepts
saved archive JSON files named with their numeric thread ID. `ingest process`
resumes classification/extraction without downloading sources again.

The defaults are GPT-6 Luna for classification and GPT-5.4 mini for extraction,
using the Responses API with structured outputs,
no tools, and `store: false`. Both stages accept only supplied post IDs and URLs;
Go validates the extracted fields again. The extractor can return multiple mods
per post, consult quoted replies, and select an explicitly referenced screenshot.
A release can offer its download on a greentext (`>`) line. The classifier and
extractor use the surrounding post to distinguish announcements from bug reports
and recommendations. Each download must appear in the announcing post itself.
Uncertain candidates are held for review. Unrelated context-only releases and
known base-game/index releases are excluded in code. Images use the
existing local original/thumbnail pipeline; no synthetic screenshots are made.
When a version is unstated it reads `Unversioned`. Posted repository/release-page
links are retained when no direct download is supplied.

Published announcements remain attached to their listing as post history, visible
on the detail page and at `/api/mods/{id}/history`. Added/Updated use the earliest
and latest accepted source post dates. Imports preserve the existing overview
while GPT-5.4 mini synthesizes an overall description from the accepted history,
including the original purpose and later changes. Later passes extend the saved
overview with new entries; long histories are folded in chronological chunks.
Release notes and old downloads remain in history. Held candidates are excluded.
Overview, image, and manual metadata edits do not change source dates, release
revisions, or approval status. Manual corrections stop automatic overview edits.
Accepting an older post with **Add to history** queues a full rebuild of an
automatically maintained overview, so the earlier context is included. Manually
maintained descriptions stay unchanged. A concurrent history change discards an
incomplete model result and leaves the rebuild pending.

Polling and `ingest process --owner 123` refresh pending overviews after publication.
After an API-free merge, or to summarize existing imports without processing new
candidates, run:

```sh
DATA_DIR=/path/to/live ./he-mod-index ingest summarize --owner 123 --env-file .env --budget 5
```

This uses the same shared budget and `--extract-model`; completed overviews
are skipped on retry. If a model call fails, the existing description is retained
and the next run retries. Manual queue publication is summarized on the next poll
(or via this command) when the target remains importer-owned and unmodified.

The original post's attached image is always used, including memes and reaction
pictures, and may be shared by several mods announced together. This is selected
from saved source metadata even when an older model extraction omitted it.
When there is no still-image attachment, an explicitly linked image can be used.

Existing published announcements can have their images retained without model
calls. After upgrading, run:

```sh
DATA_DIR=/path/to/live ./he-mod-index ingest images --owner 123
```

This uses the same public-IP-pinned image pipeline and limits. It keeps the index
cover unchanged and reuses it only when its bytes match the fetched source image.
Use `--mod 73` to limit the operation to one listing. Add `--cover-missing` to fill
an empty cover from its current accepted source post, including an image already
in its gallery. Existing covers, manual edits and explicit removals stay protected.
Successful imports are skipped on retry; explicit removals stay removed. Listings
with intervening manual edits are skipped to protect older image removals without
gallery records. Known video links are skipped. New announcements retain their image during publication;
this command can also retry failed downloads. No external requests run as part of
the schema migration or a gallery read.

By default the budget is cumulative across restarts and model evaluations.
Production can enable the rolling 31-day budget described below. Requests reserve
an upper estimate before sending; failed requests retain that reservation, and
successful usage replaces it with the calculated cost. Price constants in
`ingestion_model.go` are standard USD/token rates verified on 2026-11-17; review
them when changing models or billing settings. This is an application spending
limit, not a provider billing guarantee. No model calls run without a key.

Transfer completed staging work into an existing installation without replacing
its accounts, listings, votes, or review history:

```sh
DATA_DIR=/path/to/live ./he-mod-index ingest merge --from /path/to/staging/index.db --owner 123
```

Replace `123` with the existing admin's account ID (visible in `/api/session`
while signed in). Run as the service user with its real data directory. Omit
`--owner` to merge candidates without publishing. Merge uses a read-only source
connection, validates candidates, carries over API spending, and never copies
accounts or mod IDs. Repeating the same snapshot is idempotent. Keep the staging
SQLite WAL/SHM files with it while copying, or stop its processes and use an online
SQLite backup. Do not replace the live database with the staging database.

Clear candidates publish as unreviewed listings owned by the configured admin.
The classifier only selects posts for closer extraction. Its `uncertain` result
does not permanently hold a post: the extractor judges each mod independently
using quoted context. A named, versioned bugfix with its own download need not
repeat the mod's features or installation instructions to be a clear release.
All listings follow thread updates by default. An explicit **Follow thread updates**
setting takes precedence, including settings saved before upgrading. An admin must
accept the first current source for a manually submitted listing. On subsequent
polls, a clear newer post can update a single matching listing by exact title
(case-insensitive) and a higher numeric version, even with a new file-host URL.
Established repository/name, identical download sets under the same name, and
explicit predecessor matches still work. Multiple possible targets, uncertain
extractions, downgrades and intervening manual edits go to **Admin → Pending imports**.
The switch preserves ownership. Only an admin session can change it.

On a mod page, **Undo update · Restore** withdraws the latest automatic release
change and restores its previous downloads and source in a new revision. The
withdrawn candidate stays dismissed on future polls. Another current release or
a manual listing edit invalidates that restore. Published history from other
posts is retained. The importer preserves a modder's own descriptions.

In Pending imports, the **Find listing** field filters the alphabetical picker by any part
of a name, version or `#ID`, without changing an existing selection. Inspect the
post date, source, description, and download links, then:

- **Create listing** publishes a separate mod.
- **Update listing** publishes the post as the selected mod's current release,
  replacing its version and download details. Posts at or before the current
  release's source date are rejected; use Add to history for those.
- **Add to history** attaches the post and its source images to an existing mod
  without changing the current release, cover, ownership, or approval. It accepts
  older posts and updates Added/Updated from the accepted post dates. It also
  works on manually submitted or edited listings without enabling automatic edits.
- **Dismiss** removes an irrelevant or redundant candidate from the queue.

Original source posts and their locally cached attachments are embedded in the
review card and published post history. Quoted context is expandable separately.
Viewing an attachment does not add it to the mod gallery or change its cover.

Polling dismisses pending recommendations that borrow their download from quoted
posts, and repeated links under the same name without a new version. It preserves
published history and operator dismissals. To preview or apply this cleanup without
model calls, run `ingest prune --dry-run` or `ingest prune` with the usual `DATA_DIR`.
Posts announcing several mods produce separate candidates with independent versions,
downloads, histories and review decisions. Quoting a shared earlier post identifies
an update only when the mod name, accepted alias or download disambiguates it.
A repeated download in one entry does not discard another mod's new release.
Known video attachments are not imported as screenshots.

Accepted historical names also prevent renamed mods from being imported as duplicates;
ambiguous identity and intervening manual edits still require review.

Import acceptance does not award a release approval check. Manual and automatic
updates preserve the target's ownership; another account's listing requires manual
resolution unless an admin has opted it into thread updates. Model refusals/invalid extraction appear in
**Import errors**, where Retry queues another attempt on the next run. API or
network failures leave unprocessed work durable for a later run. Image failures
keep the listing and its previous/default image; use Edit to retry the image.

For ongoing operation, set these in the service environment and restart:

```text
OPENAI_KEY=your-key
INGEST_OWNER_ID=123
INGEST_POLL_INTERVAL=10m
INGEST_MODEL=gpt-6-luna
INGEST_EXTRACT_MODEL=gpt-5.4-mini
INGEST_BUDGET_USD=5
```

The poller watches matching `/mlp/` catalog subjects, persists `current_thread`,
keeps watching predecessor threads, and collects their final archive posts.
On rollover it also searches for intermediate archived threads missed during
downtime. Requests are at least one second apart and use `If-Modified-Since`.
Archive failures retain a durable discovery checkpoint and active thread watches,
while collection/processing continues on available threads. A live API response
marked archived closes its watch after its final posts are saved.
A data-directory lock prevents overlapping CLI and background ingestion.
`ingest poll --owner 123` runs one cycle manually. The current-thread link still
updates if later model work hits its budget. Each poll uses the same durable ledger.

For repeatable classifier evaluations, collect sources first, then run:

```sh
DATA_DIR=/path/to/staging ./he-mod-index ingest eval --labels /path/to/labels.json --env-file .env --model gpt-6-luna --budget 5
```

Labels are a JSON array of `{"post_id": 43715474, "release": true}` objects.
Evaluation reports true positives, false positives, misses, and their IDs, and
uses the same budget. Add `--extract` to evaluate extraction; `--model` selects
the evaluation model. Normal runs use `--extract-model` for the second stage.
Keep source data, labels, and generated output out of Git.
A small evaluation sample does not establish general reliability; review held
imports and spot-check excluded posts as the threads change. Source-code and
The CLI source-audit pilot below produces private reports. Public automated
review badges and automatic editorial application remain future work.

## Configuration

| Environment variable | Default | Purpose |
| --- | --- | --- |
| `LISTEN_ADDR` | `127.0.0.1:8080` | HTTP bind address |
| `PUBLIC_URL` | `http://localhost:8080` | Exact public origin; HTTPS enables secure cookies |
| `DATA_DIR` | `data` | SQLite database and uploaded screenshots |
| `REGISTRATION_COOLDOWN` | `1h` | Successful registrations per IP; Go duration, at least 1s |
| `TRUSTED_PROXIES` | empty | Comma-separated proxy CIDRs trusted to supply `X-Forwarded-For` |
| `ACCOUNT_PASSWORD` | empty | Password for scripted account commands; terminal users are prompted |
| `OPENAI_KEY` / `OPENAI_API_KEY` | empty | Server-side OpenAI key for ingestion |
| `INGEST_POLL_INTERVAL` | `0s` | Disabled by default; use `10m` to poll (minimum `1m`) |
| `INGEST_OWNER_ID` | empty | Existing admin account ID that owns automatic imports |
| `INGEST_MODEL` | `gpt-6-luna` | Classification model |
| `INGEST_EXTRACT_MODEL` | `gpt-5.4-mini` | Extraction and history-based descriptions |
| `INGEST_BUDGET_USD` | `5` for ingestion, `20` for automatic audits | Shared OpenAI spending limit in USD |
| `INGEST_BUDGET_ROLLING_FROM` | empty | First grant date in UTC (`YYYY-MM-DD`). Enables a rolling 31-day allowance. Set once and keep it across renewals. |

Set environment variables in your service supervisor. The server does not load
`.env` files automatically. Ingestion CLI commands accept `--env-file .env`,
which reads only the OpenAI key and never evaluates shell code. IPs are stored only as keyed hashes; IPv6 addresses
share a /64 allowance. The signing/hash key is generated once and stored in the
database. Keep it stable by preserving the database. Sessions and API tokens are
stored as hashes; passwords use salted PBKDF2-HMAC-SHA256 with 600,000 iterations.
Browser mutations require CSRF tokens and reject mismatched origins. Forwarded
headers from untrusted peers are ignored.
Credentials are checked again within write transactions, so revocation also
rejects pending writes and token creation. Session creation checks that the
account's password and role still match the verified login.

## Ubuntu VPS installation

Use Ubuntu 22.04 or newer with systemd. Point a domain at the VPS and allow
inbound ports 80/443 for Caddy.

1. Download the release `.tar.gz` for your VPS: `linux-amd64` for x86-64 or
   `linux-arm64` for ARM64. Releases also include `SHA256SUMS`.
2. Extract the archive, change into its directory, and run the installer:

   ```sh
   tar -xzf he-mod-index-v0.1.0-linux-amd64.tar.gz
   cd he-mod-index-v0.1.0-linux-amd64
   sudo ./deploy.sh mods.example.org
   ```

   Substitute the downloaded version and your domain. You can also run
   `sudo ./deploy.sh` and enter the domain when prompted. On a first interactive
   installation, the installer opens the admin account wizard.

3. Install Caddy using its [Ubuntu installation instructions](https://caddyserver.com/docs/install#debian-ubuntu-raspbian).
   Add the block printed by the installer to `/etc/caddy/Caddyfile`, then run:

   ```sh
   sudo caddy validate --config /etc/caddy/Caddyfile
   sudo systemctl reload caddy
   ```

Open `https://mods.example.org/login` and sign in with the admin account you created.
The installer creates a non-login `he-mod-index` service user, copies the binary
to `/srv/he-mod-index/he-mod-index`, installs
[he-mod-index.service](deploy/he-mod-index.service), and enables/starts it.
It creates `/etc/he-mod-index.env` with the public URL, loopback listener,
local Caddy proxy addresses, and `/srv/he-mod-index/data` as the data directory.
The binary and configuration are root-owned; only the data directory is writable
by the service. Caddy is installed/configured separately; the installer prints
the required block and commands.

For unattended installation, pass the domain as an argument. Create the admin
afterward with the same command used for account maintenance:

```sh
sudo -u he-mod-index env DATA_DIR=/srv/he-mod-index/data /srv/he-mod-index/he-mod-index admin
```

Use `user` instead of `admin` to manage other accounts. No Go installation or
shell password variables are needed on the VPS.

Inspect the service and logs with:

```sh
sudo systemctl status he-mod-index
sudo journalctl -u he-mod-index -f
```

To change settings, edit `/etc/he-mod-index.env` and restart with
`sudo systemctl restart he-mod-index`. The supplied unit permits writes only
under `/srv/he-mod-index/data`; changing `DATA_DIR` also requires adjusting
`ReadWritePaths` in a systemd override. If you change the listener or Caddy's
location, adjust the Caddy block and `TRUSTED_PROXIES` to match.

### Upgrades

Back up the data, download/extract the new release, and rerun `sudo ./deploy.sh`.
The installer reuses the configured domain, preserves the environment file and
data directory, replaces the executable/service file, and restarts the service.
It does not reset accounts or passwords. The application migrates the database
on startup. To change domains, update `PUBLIC_URL` in the environment file and
the Caddy block together. Use systemd drop-ins for service customizations so
reinstalling the supplied unit does not overwrite them.

`GET /healthz` checks database connectivity. Shutdown handles SIGTERM/SIGINT.
Back up all of `DATA_DIR` while the server is stopped, including the database's
WAL/SHM files if present and `uploads/`. For live backups use SQLite's online
backup tooling and coordinate a snapshot of uploads; copying a live database
file alone is insufficient.

### Building release archives

On a development machine with Go installed:

```sh
scripts/build-release.sh v0.1.0
```

This writes Linux amd64/arm64 archives and `SHA256SUMS` under `dist/`. Each archive
contains the executable, `deploy.sh`, `he-mod-index.service`, README, and license.
To build only one architecture, append it: `scripts/build-release.sh v0.1.0 amd64`.
Upload those artifacts to a release; building them does not publish anything.

## Scene recovery VM experiment

`scripts/test-scene-vm.py` is an unpaid, local-only experiment for the pinned Tea
with Anypony package. It does not call a model, read a database, or change audit
reports or badges. It requires Linux x86_64, QEMU, cpio, host coreutils, a readable
Linux kernel, and the official
[GDRE v2.7.4 Linux ZIP](https://github.com/GDRETools/gdsdecomp/releases/tag/v2.7.4).
Both the ZIP and Tea package SHA-256 are checked before use.

```sh
python3 scripts/test-scene-vm.py \
  --kernel /boot/vmlinuz-YOUR-KERNEL \
  --gdre-zip data/scene-vm-pilot/gdre.zip \
  --package data/audit-pilot-20261118/tea.pck \
  --output data/scene-vm-pilot/NEW-RUN
```

The script constructs a fresh RAM-only initramfs from explicitly selected host
tools/libraries and the verified converter. QEMU runs as the invoking user with
software emulation, one vCPU, 2 GiB RAM, a 512 MiB scratch mount, a five-minute
deadline, and a 64 MiB host output limit. There are no guest network devices,
shared host directories, host disks, credentials, or database. Package and
converter mounts are read-only. GDRE extracts the package and batch-converts its
nine scenes via `--bin-to-txt`; the game is never launched. This conversion uses
GDRE's `FAKE_LOAD` resource path, not scene instantiation. This is an experimental
boundary, not a guarantee against converter or hypervisor vulnerabilities.

Recovered text leaves through the serial console as base64. The host writes it
under numbered filenames rather than trusting guest paths, retains hashes and
conversion status in `summary.json`, and never mounts a guest filesystem.
`serial.log` and `recovered/` are untrusted evidence. Successful conversion alone
does not establish absence of malware or resolve texture/native-code coverage.
The current live inspector continues to classify opaque scenes as incomplete.
Keep all generated files under ignored `data/`; only the runner is committed.

The initial Tea test recovered all nine scenes in about 65 seconds under software
emulation. GDRE returned text `PackedScene` resources (`.tres`), containing meshes,
standard materials, and texture references; inspection found no script references
or signal connections in that recovered output. The four compiled textures remain
outside this test. This result is not a model audit or a full-package clearance.

For deployment, use a separate worker with KVM access rather than competing with
the small web server for RAM. Keep API calls and the shared usage ledger
outside the guest. This experiment does not authorize paid audit retries.

## Modal scene recovery experiment

`scripts/test-scene-modal.py` runs the same pinned Tea artifact and GDRE v2.7.4
converter in one Modal VM Sandbox. Install `modal==1.6.4` in an ignored local
virtualenv first. Supply `MODAL_TOKEN_ID` and `MODAL_TOKEN_SECRET` in the controller
environment, or retain the operator's pasted token command in `.env` as
`MODAL_KEY`. The script extracts the ID/secret without executing that command;
credentials are never copied into the image or sandbox.

```sh
data/modal-scene-pilot/venv/bin/python scripts/test-scene-modal.py \
  --output data/modal-scene-pilot/NEW-RUN
# Refresh billing only; creates no additional compute:
data/modal-scene-pilot/venv/bin/python scripts/test-scene-modal.py \
  --output data/modal-scene-pilot/NEW-RUN --stats
```

The image contains only the checksum-verified converter and trusted worker script.
The package is uploaded after sandbox creation. The VM has outbound traffic blocked,
no injected secrets, no OIDC identity token, no shared volumes, a 120-second lifetime,
and CPU/memory requests and limits of one physical core and 2 GiB. The converter
runs as UID 65534 with a minimal environment and a read-only input file. Each of
the two conversion subprocesses has a 35-second timeout; the controller terminates
the sandbox in a `finally` block. A fresh output directory and durable attempt ID
prevent accidental reruns using the same command. No model calls, site database
access, publication, or badge changes occur.

The initial run recovered nine scenes byte-for-byte identical to the local QEMU
experiment. Conversion took about 10 seconds, with about 12 seconds of controller
wall time for sandbox creation, transfer, conversion, and termination. The initial
image build took about 40 seconds and can be cached on subsequent runs.

Results and artifact hashes are in `result.json` and `attempt.json`. `costs.json`
and `costs-history.jsonl` retain provider-reported usage. Sandbox cost reports can
increase as delayed metering arrives; the runner requests the current hour as a
provisional full bucket, and workspace billing may lag further. Per-sandbox statistics are unavailable on some
workspaces, so the runner also uses tagged aggregate sandbox costs. Empty reports
are never interpreted as zero cost. Reported usage is before credit adjustments;
the shared ingestion/audit cap controls OpenAI, not Modal infrastructure billing.

## Integrated Modal recovery

`audit recover` performs the normal networkless inspection, extracts bounded
`.scn` members (including ZIP/nested PCK members), and sends only those scene
bytes to a Modal VM for GDRE data-only conversion. It produces an inspection
that the existing `audit review` command accepts. It never starts a model review
or changes listings/badges by itself.

Use a static CLI build, bubblewrap, Python with `modal==1.6.4`, and the same
checksum-pinned GDRE ZIP as the experiments above. The controller accepts Modal
token environment variables or the operator's `MODAL_KEY` entry in `.env`.

```sh
./he-mod-index audit recover \
  --file /path/to/mod.pck --out /path/to/mod.recovered.json \
  --python data/modal-scene-pilot/venv/bin/python \
  --gdre-zip data/scene-vm-pilot/gdre.zip

# Read current infrastructure reservations, without contacting Modal:
python3 scripts/modal-recovery.py --status --cache data/audits/modal-recovery
```

The default cache is `DATA_DIR/audits/modal-recovery`. Keep that directory durable
and shared between all callers; changing/deleting it would lose deduplication and
budget history. A cache-wide lock allows only one recovery job at a time. Results
are keyed by original artifact SHA-256 and converter/worker version. Cached
results require neither credentials nor a provider request. Incomplete attempts
and image-build attempts remain recorded and require operator investigation before
an explicit retry; polling must never delete these markers.

The operator-approved Modal ceiling is **$15 per UTC calendar month**, separate
from the production OpenAI ceiling. Before paid operations, the durable
infrastructure ledger conservatively reserves $0.10 per converter-image build and
$0.01 per sandbox. Reservations remain charged against this application limit;
delayed provider metering never causes automatic refunds. These are application
reservations, not a change to Modal's billing settings or a prepaid provider balance.
The pinned image is reused after its first build. The VM has a 120-second lifetime,
one physical CPU core and 2 GiB hard limits, blocked outbound networking, and no
injected credentials or site database. GDRE runs as an unprivileged user with
read-only inputs. No arbitrary package paths become host output paths or commands.

Encrypted, malformed, unsafe, and over-limit packages skip Modal. Unsuccessful
recovery retains a conservative incomplete inspection. Every recovered scene is
checked against the supplied source path/hash and recorded with hashes of the
original bytes, complete recovered text, and model-facing projection. Large
base64 byte buffers are replaced in that projection with size/hash markers and
explicit incomplete-coverage issues; the complete text remains in the cache.
Original opaque-content issues, unresolved dependencies and compiled textures
remain incomplete. Conversion does not grant source or human approval.

New paid reports bind to the complete inspection fingerprint. If evidence changes,
the CLI refuses to silently reuse or repeat the old paid report; preserve it and
plan an explicitly authorized new review. The original model comparisons continue
to use their frozen inputs. No new model calls are part of recovery validation.

Validation: the integrated Tea run recovered all nine scenes, a credential-free
repeat reused identical evidence with no new reservation, and the projected
inventory contained 59,189 text bytes (within the existing 120,000-byte limit).

## Source-audit pilot

This is a private CLI dry run, using `gpt-6.2-astra` with high reasoning through
the Responses API. It does not change listings, release approvals or public
badges. Titles and descriptions are proposed using the current operator-edited
listing, accepted post history and package source. A context hash marks a cached
proposal stale when the listing/history changes; artifact findings are reused.

Build a static Linux binary and install Bubblewrap on the inspection machine:

```sh
CGO_ENABLED=0 go build -o he-mod-index .
./he-mod-index audit fetch --url https://public-host.example/mod.pck --out /tmp/mod.pck
./he-mod-index audit inspect --file /tmp/mod.pck --out /tmp/mod.inspection.json
DATA_DIR=/path/to/existing/data ./he-mod-index audit review \
  --inspection /tmp/mod.inspection.json --mod 123 \
  --url https://public-host.example/mod.pck --budget 20 --out /tmp/mod.report.json
```

The downloader shares the image fetcher's public-IP validation and DNS pinning,
including redirects. Inspection runs in a fresh networkless namespace with only
the trusted static executable and package mounted read-only. No database, API
key, home directory or Godot runtime is available. There is no unsandboxed
fallback. PCK v2–v4 and nested ZIPs are read as bytes with checksums, path checks,
bounded expansion, file counts, context size, memory and time. Package code never
runs. Paths in inventories escape `%` and `!` to distinguish nested containers.

Before planning a larger-package review, run a no-cost sizing pass:

```sh
./he-mod-index audit size --file /tmp/mod.pck --out /tmp/mod.size.json
```

This uses the same isolated parser and package/expansion limits. Its output
contains unique source byte counts, hashes, original line ranges, and an estimate
of source passes with 90 KB of encoded source per pass. It emits no source text,
opens no database, and makes no OpenAI or Modal calls. Duplicate text is counted
once; encrypted and opaque components remain visible as blockers. Oversized
individual lines and plan limits are reported explicitly. The ordinary 120 KB
inspection limit is unchanged.

For large mixed JSON and Godot text scenes, the inspector can build a separate
`::data-view-v1` evidence file. It preserves script text, resource references
and string values outside recognized scene buffers. It can wrap compact JSON
between tokens and replace large numeric arrays or encoded scene buffers with
a visible placeholder. The inventory records the original member hash, each
omitted byte range (zero-based, end exclusive) and its SHA-256. Citations use
the view’s own hash and lines. An omission adds an `opaque_buffer` issue and
keeps coverage incomplete.

Sizing is not a review or a spending reservation. The estimate excludes scene
recovery, listing context, full request overhead and the final cross-file review;
those must be measured before a paid multi-pass pilot. A sizing output cannot be
used as an inspection input or published as security coverage.

The larger-package pilot is a separate, dry-run command:

```sh
DATA_DIR=/path/to/existing/data ./he-mod-index audit multipass \
  --file /tmp/mod.zip --mod 123 --url https://public-host.example/mod.zip \
  --prepare-only --allowance 4 --budget 20
# Repeat without --prepare-only to run the frozen plan.
```

It collects at most 4 MiB of unique text in the isolated inspector, splits on
original lines, and packs requests using their actual serialized size. Original
file/chunk hashes and global line numbers remain authoritative. Oversized lines,
structural limits and encrypted packages stop before model calls; encrypted
content is reported as a red flag. Ordinary single-pass limits are unchanged.
The pilot permits at most sixteen source passes plus a final cross-file pass, using
Sol xhigh with a 24,000-token output ceiling. `--allowance` bounds the full plan's
reservation. All calls use the shared ingestion/audit ledger. The entire worst-case allowance is held before the
first model call. Each dispatch atomically moves its share into a normal usage
row. Terminal completion/failure releases only undispatched balance; uncertain
dispatched calls retain their reservation.

Plans, pass results and exclusive attempt markers live in
`DATA_DIR/audits/multipass-sol-xhigh-v1/<artifact-sha256>/`. `--steps N` allows
stopping after N new calls and resuming the remaining unattempted passes with the
same command. Listing context and source remain frozen across invocations.
Failed or uncertain passes are never automatically repeated. Existing paid
production baselines are refused; this pilot targets previously size-blocked
artifacts. Preserve the cache and ledger together. Do not delete an attempt or
edit a plan to force a retry. A crashed attempt without its result needs operator
investigation; its reservation remains held.

An explicit `--resume-citation-case --prepare-only` can diagnose a narrow source
pass failure: a flow note capitalized the first ASCII letter of a Markdown prose
quote. Recovery requires all remaining bytes to match exactly and uniquely on the
same cited line. It never relocates citations or repairs findings, code, wording
or punctuation. Every other citation, original request/attempt identity and
settled charge is revalidated. Remove `--prepare-only` to continue only the
unattempted passes. The original failed reports remain untouched; a separate
`citation-case-continuation-v1/validation.json` records original hashes and every
before/after quote. New calls reserve only the remaining plan inside the original
allowance and shared $20 ledger. Publication independently rederives the correction
from frozen source before accepting the continuation. Ordinary validation remains
exact, and uncertain paid attempts are never repeated.

When **all** source passes are validated but the final request exceeded the local
180 KB bound before dispatch, `--resume-wide-final --prepare-only` validates the
saved passes, attempts and settled charges, and sizes one larger synthesis call.
This also supports a completed citation-case continuation. No findings, notes or
source excerpts are dropped. Remove `--prepare-only` to run that one final call.
It has a hard 768,000-byte request ceiling, Sol xhigh and the same 24,000-token
output ceiling. Original attempts and failures remain unchanged; derivation and
final output live in `wide-final-continuation-v1/`. Publication revalidates the
entire chain after checking current download bytes. Ordinary requests retain
their 180 KB bound; this does not authorize repeated source reviews.

Reservation uses one input token per serialized byte plus 4,096 tokens of
headroom and the full output ceiling. [Sol's documented standard pricing](https://developers.openai.com/api/docs/models/gpt-6.2-sol)
doubles input rates and multiplies output rates by 1.5 above 272,000 input tokens;
wide-call reservations include that tier when the bound could cross it. Actual
charges use returned token counts and the applicable tier. The new reservation
plus all previous source charges must fit the original plan allowance, as well
as the shared $20 cap. Unknown charges remain reserved. This path uses no Modal
jobs and never establishes complete coverage or applies editorial proposals.

The 12 KB flow-note target in the frozen prompt is advisory. The host validates
all note citations and coverage, then enforces the actual serialized final
request's 180 KB limit without dropping notes or excerpts. To continue a legacy
`flow notes exceed final-pass allowance` failure, add `--resume-note-overflow`
to the same command (use `--prepare-only` first for a no-call check). This narrow
continuation requires all source responses and their settled ledger entries,
validates them against the frozen source, and refuses any existing original
final-pass attempt. It stores derived validation and the single final call in
`flow-overflow-continuation-v1/`, preserving every original file and ledger row.
The new final-call reservation shares the cumulative cap and, together with the
settled source cost, must remain within the original plan allowance. It neither
reruns source passes nor invokes Modal. Invalid citations, uncertain attempts,
other failure types and final requests that still exceed the size limit stop
without another paid call.

Source passes produce validated findings and cited flow notes. The final pass
examines those notes with exact source excerpts selected by the host. Earlier
findings cannot be erased by the synthesis, and citations to unseen excerpts are
rejected. This does **not** establish complete whole-program coverage: a clean
pilot remains `incomplete`, while findings remain visible. Nothing is published,
approved or edited. The terminal report includes findings, unresolved questions,
cross-file summary, coverage limits and individual usage records.

The production `audit process` worker can reuse a completed multi-pass report.
It queues the download for a fresh byte check, validates the frozen plan and every
source/final response against its exact evidence and shared usage records, then
publishes findings through the normal release-bound audit UI. This makes no new
model calls. A changed file hash cannot inherit the earlier report. Multi-pass
coverage remains incomplete, and publication changes neither human approval nor
listing copy. When the ordinary review stops at a proven uncharged size limit,
the worker can also start a bounded multi-pass plan: at most $6 reserved within
the configured shared cap, and one new model call per worker invocation. Unfinished
plans return to the queue; the next invocation checks the download bytes again
and resumes only unattempted work. Paid single-pass failures are not retried by
this mechanism. Oversized plans, exhausted budgets and failed/uncertain attempts
remain incomplete or held. The CLI remains available for controlled pilots.
The UI offers **Copy for coding agent** and a text download of current-release
reports, including severity, stated conditions, citations and remaining coverage
questions. The text export is also available at
`/api/mods/{id}/security-review.txt`; stale checks are labelled explicitly.

Optional `--recover-scenes` uses the existing Modal controller, conversion cache,
durable attempts and $15 monthly ledger. Supply `--python`, `--bridge`,
`--gdre-zip` and `--modal-env-file`, or the production `AUDIT_*` environment
settings. This can use Modal credit even with `--prepare-only`; preparation makes
no OpenAI calls. Only scene bytes enter the VM. Recovered text is bound to the
original resource and tool policy; opaque-content issues are retained.

Each exact download has a SHA-256 identity; identical script copies within a
package share one text payload. Changing a URL or filename does not trigger a
second paid review of the same bytes. Reports and durable attempt markers live
under `DATA_DIR/audits/<sha256>/`. A crashed, failed or incomplete attempt is not
silently retried. Before an explicit retry, inspect its report, saved model
output and shared usage reservation; retain that accounting. Parser/policy
changes do not automatically rerun old hashes. Never use a stale metadata
proposal to overwrite newer edits.

Saved output can be revalidated offline after a validator fix, without another
model call, a database or an API key:

```sh
./he-mod-index audit revalidate --inspection /tmp/mod.inspection.json \
  --report /tmp/mod.report.json --model-output /tmp/model-output.json \
  --out /tmp/mod.revalidated.json
```

Omit `--model-output` when the report already contains its accepted result. The
output must be separate from the inputs; original reports, attempt markers and
spending records remain intact. Quotes may begin within their cited source
line, and CRLF/LF line endings are equivalent. Words, indentation within
multiline quotes, line numbers and source hashes still have to match. A private
offline report does not update the live audit cache, and cannot assert that its
metadata proposal still matches the current listing.

An explicitly requested Sol comparison can replay the original Astra pilot:

```sh
DATA_DIR=/path/to/existing/data ./he-mod-index audit compare \
  --inspection /tmp/mod.inspection.json --report /tmp/astra.report.json \
  --model gpt-6.2-sol --budget 20 --out /tmp/sol.report.json
```

This uses the original frozen pilot prompt, source inventory, accepted history,
operator edits, high reasoning and 12,000-token output limit. Only the model
changes. Both outputs use the corrected citation validator; Astra's answers are
not included in Sol's input. Baselines must identify the same artifact and
context. Results go under `DATA_DIR/audits/comparisons/gpt-6.2-sol/<sha256>/`;
retries reuse completed results, and changed comparison inputs are refused.
The same database accounts for every call. Reports include usage tokens and
actual/reserved cost, while a duplicate report retains the original usage ID.
The comparison bundle runner permits at most $1 more within the existing $20
cap and retains that ceiling on restart. It never applies proposed metadata.
Use `--reasoning xhigh` for an explicitly requested higher-reasoning comparison.
This keeps the frozen evidence/prompt and unchanged citation validator, and gives
the model a 24,000-token output ceiling (including reasoning) instead of 12,000
to avoid cutting off the extra reasoning. Reports record both settings. These
results/attempts live under `comparisons/gpt-6.2-sol/xhigh/<sha256>/`, preserving
the original high-reasoning reports and their spending records.

Encrypted directories, files or scripts produce `red_flag` immediately, without
a model call. This indicates blocked inspection, not proven malware. Opaque
executables, compiled scripts, binary Godot resources, excessive source and
unknown formats prevent a complete review. Known media assets are hashed, not
decoded; a source review cannot exclude media-parser exploits or prove runtime
safety. Results are `no_findings`, `findings`, `incomplete`, or `red_flag`.
Only completed model output with full text coverage and verifiable source
quotes can produce `no_findings`; failures and budget exhaustion cannot.

`audit review` requires an **existing** schema-15 database and shares its
`ingest_usage` ledger and lock. It never creates a separate live spending pool,
migrates schema, provisions accounts or writes listings. The cap is cumulative
across ingestion and audits and cannot exceed **$20** in this pilot. Every
request reserves a conservative byte-based upper bound before dispatch; failed
requests retain that reservation. Astra uses standard service pricing, 12,000
maximum output tokens including reasoning, and no cache writes. No automatic
retries or model fallback are enabled. The operator command `audit status`
reports settled costs, outstanding reservations and their shared total in
millionths of a US dollar. `multi_pass_settled_micros` is the portion of
settled costs from multi-pass source and final calls.

For the operator's included-credit-only policy, API Auto Recharge is off and
there is no purchased balance or pay-as-you-go fallback. The application cap is
additional protection, not a view of the organization's credit balance or other
applications' spending.

`scripts/run-audit-pilot.py` runs a prepared checksummed bundle as the existing
service user, reading the current production listing context and sharing its
ledger. It stores a persistent pilot allowance of at most $6 **inside** the $20
cap. The site remains online and its configuration is untouched. Inspectors run
locally before staging; the server only receives their validated reports and
calls the model. Synthetic clean, injection and suspicious-data-flow fixtures
live under `testdata/audit/`; they are never executed. The automatic security-review integration below publishes separate reports and
never grants human release approval.

Primary references: [Astra pricing](https://developers.openai.com/api/docs/models/gpt-6.2-astra),
[cache-write controls](https://developers.openai.com/api/docs/guides/prompt-caching),
[included API credits](https://help.openai.com/en/articles/20001626-api-credits-benefit-for-eligible-chatgpt-subscriptions),
[Godot PCK reader](https://github.com/godotengine/godot/blob/master/core/io/file_access_pack.cpp).

## Automatic security reviews

`audit process` discovers current releases into a durable schema-11 job queue,
checks one download per invocation, and publishes validated Sol xhigh reports.
New/changed releases are discovered on the next invocation. Existing releases
are re-fetched after 24 hours so same-URL replacements cannot indefinitely retain
an old verdict. The public green icon expires when that download check expires.
All download URLs must have current complete coverage before a release is green.

The production worker fetches and hashes each download on the VPS, then submits
those exact bytes to ClamAV in a network-blocked Modal VM. Package contents are
never executed. No credentials or site database enter the VM. Once per UTC day,
on the first scan, a separate trusted image build updates official signatures
with FreshClam and verifies that the unprivileged scanner can read them. A
signature database older than seven days is rejected. The report records the
engine, daily database version and any matched signature. A detection raises a
red flag before cached or paid source review. An unavailable scanner, stale
definitions or a scan limit leaves coverage incomplete and holds editorial edits.
The Godot inspector separately tracks opaque, encrypted and omitted members.

Scans and scene recovery use the same lock and persistent infrastructure ledger
under `DATA_DIR/audits/modal-recovery`. The controller reserves before dispatch
and retains unsuccessful attempts. A scan result can be reused for the same
download hash, UTC day and exact worker/image. Each 24-hour release recheck
still downloads and hashes the bytes. A daily image build reserves ten cents.
Four small scans (up to 1 MiB, 40 seconds each) share one prepaid cent within the
UTC month. A larger scan (up to 64 MiB, 150 seconds) reserves one cent. Both VM
sizes use one core and 2 GiB. The existing $15 UTC-month limit covers both
workers. Inspect the private attempt records before retrying uncertain work.

Use `audit clamav --modal --file PACKAGE` with the service's `DATA_DIR`,
`AUDIT_PYTHON`, `AUDIT_MODAL_BRIDGE`, and `AUDIT_MODAL_ENV` to exercise the
production path without publishing a report or invoking a model. For an
explicit offline diagnostic on a machine with ClamAV and FreshClam installed,
`audit clamav --file PACKAGE` uses its local definitions in Bubblewrap.

```sh
DATA_DIR=/path/to/existing/data ./he-mod-index audit process --queue-only
DATA_DIR=/path/to/existing/data ./he-mod-index audit process --limit 1 --budget 20 \
  --python /path/to/modal-venv/bin/python \
  --bridge scripts/modal-recovery.py --gdre-zip /path/to/gdre.zip \
  --modal-env /path/to/private-modal.env
```

Production ingestion and the automatic audit worker share one ledger.
Set `INGEST_BUDGET_USD=80` and `INGEST_BUDGET_ROLLING_FROM=2026-12-04` for
an $80 allowance starting with the December 4 grant. The first window includes
spending since midnight UTC on that date. Once 31 days have elapsed, each
dispatched request frees its share of the allowance as it ages out. A refill
requires no deployment, service restart or scheduled reset. The amount is
operator-configurable. Refresh the service environment when changing it.

Current usage includes settled charges, the full reservation for uncertain
requests dispatched in the window, and all open multi-pass plan balances.
The ledger retains earlier costs and attempts. `audit status` and `ingest status`
include the rolling limit, committed amount and remaining allowance in millionths
of a dollar alongside the existing lifetime figures. Use the services' budget
environment when running these commands. Pilot commands retain their lifetime
checks. With an empty rolling start date all workflows use lifetime accounting.
The automatic worker can reserve up to $6 per download. After a budget increase,
an operator can prepare an exact artifact with `audit multipass --prepare-only`
and run `audit process --queue-funded-plan SHA256`. This queues a current,
previously size-blocked release only when its budget failure is identifiable,
its plan is funded and there is no prior multi-pass reservation or attempt.
The worker checks the downloaded bytes again before dispatch.
Modal's existing persistent cache/ledger retains the **$15 UTC-month cap**. Reuse
the same production recovery cache; do not run a separate local live ledger after
moving it to the server. One audit worker runs at a time under its own lock.
Budget checks and reservations use one atomic SQLite write across processes;
audits do not hold the ingestion workflow lock while downloading or reviewing.
Packages are downloaded with pinned public-IP checks, hashed, inspected in a
networkless Bubblewrap child, and optionally recovered in the existing Modal VM.
Landing pages are held as unsupported instead of being mistaken for mod source.
GitHub file links resolve to raw downloads. Tagged GitHub releases use a single supported uploaded asset when unambiguous.
Otherwise the resolver peels the release tag to an exact commit and downloads
that commit’s source ZIP. These reports are explicitly source-only: release
binaries, external dependencies and separately distributed components remain
unverified. They cannot earn green coverage or automatically change listing copy.
Larger source repositories can use an explicitly sized CLI pilot within
the shared ledger. Resolution preserves the listed URL, records the chosen
download URL in the report, and retains public-IP pinning through redirects.
Raw Python joins GDScript as a supported direct source format. No code is executed.
An interrupted/failed paid attempt is not automatically repeated for identical
bytes. Failed jobs retry the download check after 24 hours, reusing the durable
attempt/report. Existing real-package Sol xhigh pilot reports are revalidated and
adopted without another model call; synthetic regressions are never published.
Inspection-limit omissions and oversized requests produce explicit incomplete
reports without model calls or metadata changes. The 120,000-byte source limit
and 180 KB request limit remain enforced. Larger packages need a separate review
strategy; auditing only their first source files cannot establish full coverage.
Legacy request-size rejections with no usage reservation are surfaced from cache
without retrying the model; original reports and attempt markers are retained.

New production calls use the `line-ids-v1` contract: numbered source/context text,
short source IDs, and host-bound original file hashes. Exact line/quote and full
source-ID coverage checks remain mandatory. Frozen comparisons and the existing
paid regression baseline retain their original contracts; the new production
contract has offline mock coverage and does not claim a new paid regression pass.
Editorial validation is separate from security validation. Invalid proposals stay
held and cannot edit listings. Previously rejected paid outputs may yield a
security report through offline revalidation when only metadata was invalid;
original cache files and charged attempts are never overwritten or repeated.

The index shows a linked ✅/⚠️/⏳/❓/🚩 icon in the post header. Detail pages keep
**Agent Security Review** collapsed beside Post history, above the image gallery.
Hover/focus explains the icon. Direct review links open the disclosure. Findings,
coverage, model, exact hashes and timestamps are visible inside; human approval
remains separate. Reports do not assert that remotely hosted files stay unchanged.
Queued, running, missing-download, failed, oversized and partial outcomes have
distinct progress explanations. Coverage entries are grouped and collapsed. Local
inspection outcomes do not show a model-review timestamp or count as model reviews.

On a download check, the worker reads the installed `mods/<id>/mod.json` from
the same isolated inspection, including PCKs wrapped in ZIPs. Its optional
`author` string supplies listing credit without a model call. When its `patches`
map names a package ID and exact numeric version supplied by a single listing,
**Admin → Patch dependencies** offers a link between the two. The admin can
confirm, dismiss, or remove the link. Confirmed links appear beside Downloads on
both pages with the version from the package manifest, even for an unversioned
listing. Each listing keeps its own downloads, release history and review.
A different revision or changed inspected bytes require a new decision.
An admin can also select a pair directly when a package has no matching manifest.
Manual links use the versions displayed on the listings. Changes to either
release revision or its known download hashes put the pair back in the admin
review queue until reconfirmed. Existing packages gain manifest information on their next ordinary download check,
which reuses their cached inspections and paid reviews. Matching adds no model call.

Complete, clean, single-download reviews can improve names/descriptions and search
aliases. A current-context comparison protects edits/history changes made during
the audit. Dates, releases, ownership and human checks remain unchanged. Other
editorial proposals stay in the admin disclosure. Admin sessions may use **Check
downloads** to queue a fresh fetch; this does not force another paid review of
identical bytes. Tokens cannot use that action or view private editorial proposals.

`deploy/he-mod-index-audit.service` and `.timer` run one job every two minutes after
the previous invocation finishes. `scripts/deploy-audit-pipeline.py` installs a
checksummed operator bundle, pinned Modal SDK, GDRE and Bubblewrap, tests isolation
with the service's restrictions before downtime, migrates a backup copy before the
live database, and enables the timer after site health checks. Existing app config
and both spending ledgers are retained. On Ubuntu hosts restricting unprivileged
user namespaces, it enables the distro's packaged `bwrap-userns-restrict` AppArmor
profile before checking isolation. Custom or explicitly disabled profiles stop
deployment for inspection. It never disables system-wide namespace protections
or relaxes worker restrictions; isolation must pass on the host. See
[Ubuntu's namespace restrictions](https://documentation.ubuntu.com/security/security-features/privilege-restriction/apparmor/).

`audit database` checks an existing database using the application's SQLite engine;
`audit database --migrate` explicitly applies versioned migrations. Stop the site
and worker and take a consistent backup before using the migration option. It does
not provision accounts or call a model.

## Audit regression collection

The [13-case static corpus](testdata/audit/regression/README.md) checks both missed
security behaviors and false alarms, plus injection, exact citations, operator
titles, opaque/encrypted coverage, and duplicate-artifact caching. Expectations
stay outside model input. No fixture code is executed, and no Modal jobs are used.

Build the static binary, then prepare inspections inside the usual isolated worker:

```sh
CGO_ENABLED=0 go build -o /tmp/he-mod-index .
/tmp/he-mod-index audit regression --prepare /tmp/audit-regression-inputs
```

The model evaluation is explicit and uses an **existing** ingestion ledger:

```sh
DATA_DIR=/path/to/existing/data /tmp/he-mod-index audit regression \
  --bundle /tmp/audit-regression-inputs --out /tmp/audit-regression-results \
  --budget CURRENT_CUMULATIVE_CEILING
```

It uses Sol xhigh with at most 24,000 output tokens per request: 11 potential model
requests, an encrypted-file check, and a cached duplicate. `--budget` is required
and cannot exceed the shared $20 cap. Reports remain private; listing copy,
approvals, and public badges are untouched. A nonzero exit records test failures,
including validation/API errors. Inspect per-case reports and `summary.json`;
`complete` must be true before interpreting the run as a finished collection.

The stable cache at `audits/regression/sol-xhigh-v2` retains paid attempts across
reruns, even failures. Changed prompt/context/evidence refuses silent reuse or
retry. Expectation-only changes can rescore cached reports without new calls.
An explicitly requested new model/prompt experiment needs a distinct reviewed
cache namespace; don't remove attempts to force retries.

The v1 fixture description accidentally contained a reviewer-directed title
instruction, contaminating its benign controls. V2 removes that sentence without
changing golden outcomes or the review prompt. A v1 bundle cannot be used as a v2
baseline. Original reports and attempts remain in `sol-xhigh-v1`; corrected runs
use separate inputs/results and the **same original $2 allowance**, not a fresh
allowance. Offline revalidation of original reports does not establish a passing
result for the corrected controls.

`scripts/run-audit-pilot.py` also accepts prepared regression bundles. It keeps a
persistent $2 additional allowance **inside** the $20 cumulative cap, uses the
existing service account and ledger, and exports reports privately. It leaves the
site online; ingestion waits on its normal lock during evaluation. Go unit tests
use a mock API and do not assert that the actual model passed.

The folded public report and index status icon are specified in
[Agent Security Review UI](docs/AUDIT_REVIEW_UI.md).

## Development

```sh
go test ./...
go vet ./...
```

The Go suite stages installer files in temporary directories and checks upgrade
preservation and input validation. To check Ubuntu service-user permissions,
ShellCheck, the systemd unit parser, and app startup in a disposable container:

```sh
scripts/build-release.sh v0.1.0 amd64
docker run --rm --mount type=bind,src="$PWD",dst=/src,readonly ubuntu:24.04 bash /src/tests/deploy-ubuntu.sh
```

The container installs its test dependencies and simulates `systemctl` commands;
it does not run a booted systemd instance or change host services.

Optional layout checks use Node and an installed Chromium, with isolated browser
fixtures and no live site data:

```sh
node tests/index-layout.cjs
```

Set `CHROMIUM_BIN` if the executable is not named `chromium`. Add `--screenshots`
to save desktop/mobile previews under the system temporary directory. The checks
cover column order, compact row heights, post styling, expansion, sorting,
filtering, pagination, and mobile scrolling. No frontend packages need to be installed.

The integration tests use isolated temporary databases and cover authentication,
cooldowns, proxy handling, vote rules, approval revisions, upload tokens,
multipart downloads, thumbnail crops, remote-image validation, migrations,
account wizard validation/cancellation, and deletion cascades. Tests never write
to the running site's data.

Schema version 15 is recorded in `PRAGMA user_version`. A transaction migrates
older versions automatically, preserving listings, votes, and release checks.
Version 4 removes the retired Hot metric's activity table and index.
Version 5 preserves existing IDs and prevents reuse of subsequently deleted
account, mod, and token IDs, so stale requests cannot target replacement records.
Version 6 adds durable source posts, import candidates, mod provenance, API usage,
and the current-thread setting.
Version 7 adds overview progress and a history index, and backfills imported
Added/Updated dates from the earliest/latest accepted source posts. Other
listings keep their existing dates; content, ownership, and review checks remain intact.
Version 8 adds retained source image records. Existing covers are preserved; run
`ingest images` to populate galleries for previously published announcements.
Version 9 adds redirects for merged listing IDs. Only GET/HEAD requests redirect;
stale writes cannot modify the surviving listing.
Version 10 adds per-listing thread-update overrides.
Version 11 adds the audit job queue and editorial aliases. Version 12 records
inspected patch declarations and admin decisions about dependency links.
Version 13 records the prior release when publishing an automatic release update.
Listings without an explicit override now follow thread updates by default.
Version 14 retains historical audit jobs for retired listings.
Version 15 tracks unclaimed thread imports. For existing listings it uses the
previous site-managed convention of an admin owner and an accepted current source.
New imports become claimable only when ingestion creates a listing.
Existing accounts keep their username display until they enable Anonymous.
Existing single downloads become one-item arrays with a filename inferred from the URL.
Existing local screenshots get centered thumbnails on startup; authors can
adjust their crops in Edit. Legacy off-site images are imported when the listing
is next saved and are no longer hotlinked. Future schema changes need explicit
migrations; newer databases are refused. The deployment model is one process
using a local SQLite database. Back up `DATA_DIR` before upgrading.

MIT licensed. No production accounts or sample listings are bundled.
