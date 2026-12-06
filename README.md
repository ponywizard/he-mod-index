# Home: Equestria mod index

[Browse the mod index](https://mods.pones.top/)

The index collects community mods for *Home: Equestria* from the game’s threads
on 4chan’s /mlp/ board and from mod authors. Each listing puts the current
download links alongside the release history, so you can find a mod after its
announcement thread has been archived.

## Finding a mod

Search by name, author, description, or filename. Open a listing for download
links, game compatibility when the author provides it, and any known patch
dependencies. **Post history** links back to the original announcements. Gallery
images are labeled with the release they came from.

The [RSS feed](https://mods.pones.top/feed.xml) lists the 100 most recently
updated mods. The catalog is also available as [JSON](https://mods.pones.top/api/mods),
with a [read-only API guide](https://mods.pones.top/AGENTS.md) for tools that
need individual releases, screenshots, or review reports.

## Reading release checks

A check beside the mod’s name means a human reviewer checked that release. It
fades when the version or set of download URLs changes.

The **Agent Security Review** icon opens the automated report. ClamAV scans the
download in an isolated Modal VM, and static analysis examines the available
source without running the mod. The report identifies the exact file by SHA-256
and shows findings and gaps in coverage. A green icon requires a fresh, complete
review with no findings for every current download. Download checks expire after
24 hours.

## Maintaining a listing

Signed-in authors can add a mod or edit their listings under **Account → My
mods**. If a thread import credits your username, open it and choose **Claim
listing** to manage its description, images, and downloads. [Sign in](https://mods.pones.top/login)

## Working on the code

The site uses Go and SQLite. The binary embeds the HTML, CSS, and JavaScript,
so frontend changes need no build step. Run the backend checks with Go 1.25 or
newer from the repository root.

```sh
go test ./...
go vet ./...
```

The index software is MIT licensed.
