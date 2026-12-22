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

Anyone can vote using the arrows on the index or a listing. Each IPv4 address
or IPv6 /64 shares one vote per mod. When you vote, a one-year browser cookie
remembers your choice if your network changes. If the new network already has
a vote, its choice takes precedence. Select the opposite arrow to change the
vote, or select the same arrow again to clear it.

The [RSS feed](https://mods.pones.top/feed.xml) lists the 100 most recently
updated mods. The catalog is also available as [JSON](https://mods.pones.top/api/mods),
with a [read-only API guide](https://mods.pones.top/AGENTS.md) for tools that
need individual releases, screenshots, or review reports.

## Automated review symbols

The emoji beside the author opens the **Agent Security Review**. ClamAV scans
the download in an isolated Modal VM, and GPT-6.2 Sol reviews the available
source without running the mod.

| Icon | Automated review status |
| --- | --- |
| ✅ | Every current download has a fresh, complete review. ClamAV detected no threat and the source review found no concerns. |
| ⚠️ | The source review found a concern. Open the report for the finding and its evidence. |
| 🚩 | ClamAV detected a threat, the package contains encrypted content, or the source review found a serious security issue. |
| ⏳ | The release is queued for automated review. |
| ❓ | The release is unreviewed, the review is running or incomplete, or an earlier result is stale. Open the report for the reason. |

Each report identifies the exact file by SHA-256 and lists any gaps in coverage.
Download checks expire after 24 hours.

## Maintaining a listing

Signed-in authors can add a mod or edit their listings under **Account → My
mods**. If a thread import credits your username, open it and choose **Claim
listing** to manage its description, images, and downloads. [Sign in](https://mods.pones.top/login)

Admins can choose **Edit author** on a listing to correct its public credit.
The correction stays in place across releases until an admin selects **Use
automatic credit**. Ownership stays the same. On an unclaimed import, the
corrected name determines which username can claim it.

## Working on the code

The site uses Go and SQLite. The binary embeds the HTML, CSS, and JavaScript,
so frontend changes need no build step. Run the backend checks with Go 1.25 or
newer from the repository root.

```sh
go test ./...
go vet ./...
```

The index software is MIT licensed.
