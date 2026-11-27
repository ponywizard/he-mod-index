package main

import (
	"net/url"
	"regexp"
	"strings"
)

func (m *mod) setCreatorCredit(manifestAuthor string) {
	if manifestAuthor != "" {
		m.Author, m.AuthorSource = manifestAuthor, "manifest"
		return
	}
	// A repository namespace is a fallback for an anonymous announcement.
	// Manual submissions and named announcements already have a display credit.
	if m.SourceURL == "" || !strings.EqualFold(m.Author, "Anonymous") {
		return
	}
	owner := githubRepositoryOwner(m.RepositoryURL)
	for _, d := range m.Downloads {
		candidate := githubRepositoryOwner(d.URL)
		if candidate == "" {
			continue
		}
		if owner == "" {
			owner = candidate
		} else if !strings.EqualFold(owner, candidate) {
			return
		}
	}
	if owner != "" {
		m.Author, m.AuthorSource = owner, "github"
	}
}

var githubOwnerName = regexp.MustCompile(`^[a-zA-Z0-9]+(?:-[a-zA-Z0-9]+)*$`)
var githubRepoName = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

func githubRepositoryOwner(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Scheme != "https" && u.Scheme != "http" {
		return ""
	}
	parts := strings.SplitN(strings.Trim(u.EscapedPath(), "/"), "/", 4)
	if len(parts) < 2 || len(parts[0]) > 39 || !githubOwnerName.MatchString(parts[0]) ||
		!githubRepoName.MatchString(parts[1]) || parts[1] == "." || parts[1] == ".." {
		return ""
	}
	switch strings.ToLower(u.Host) {
	case "github.com":
		switch strings.ToLower(parts[0]) {
		case "apps", "collections", "features", "marketplace", "orgs", "search", "settings", "sponsors", "topics", "trending", "users":
			return ""
		}
		if len(parts) > 2 {
			switch parts[2] {
			case "archive", "blob", "raw", "releases", "tree":
			default:
				return ""
			}
		}
	case "raw.githubusercontent.com":
		if len(parts) < 4 || parts[2] == "" || parts[3] == "" {
			return ""
		}
	default:
		return ""
	}
	return parts[0]
}
