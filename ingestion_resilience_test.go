package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestPollingRolloverSurvivesArchiveOutageAndRetriesDiscovery(t *testing.T) {
	a := testApp(t)
	archiveDown := true
	f := &threadFetcher{}
	f.client = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		f.last = time.Now().Add(-2 * time.Second)
		body := ""
		status := 200
		switch {
		case r.URL.Path == "/mlp/catalog.json":
			body = `[{"threads":[{"no":43730000,"sub":"Home: Equestria #12"}]}]`
		case r.URL.Path == "/mlp/thread/43730000.json":
			body = `{"posts":[{"no":43730000,"time":200,"sub":"Home: Equestria #12"}]}`
		case strings.Contains(r.URL.Path, "/search/"):
			if archiveDown {
				return nil, fmt.Errorf("archive down")
			}
			body = `{"0":{"posts":[{"num":"43720000","thread_num":"43720000"}]},"meta":{"total_found":1}}`
		case strings.Contains(r.URL.Path, "/api/chan/thread/"):
			if archiveDown {
				return nil, fmt.Errorf("archive down")
			}
			id := r.URL.Query().Get("num")
			body = `{"` + id + `":{"op":{"num":"` + id + `","thread_num":"` + id + `","timestamp":100},"posts":{}}}`
		default:
			status = 404
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	if err := a.pollThreadsWith(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	var current, from string
	a.db.QueryRow("SELECT value FROM settings WHERE key='current_thread'").Scan(&current)
	a.db.QueryRow("SELECT value FROM settings WHERE key='thread_archive_from'").Scan(&from)
	if current != "43730000" || from != "43715264" {
		t.Fatal(current, from)
	}
	var count int
	a.db.QueryRow("SELECT count(*) FROM ingest_posts WHERE thread_id=43730000").Scan(&count)
	if count != 1 {
		t.Fatal("successor not saved")
	}
	archiveDown = false
	if err := a.pollThreadsWith(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	a.db.QueryRow("SELECT count(*) FROM ingest_posts").Scan(&count)
	if count != 3 {
		t.Fatal("predecessor or intermediate lost", count)
	}
	a.db.QueryRow("SELECT count(*) FROM settings WHERE key='thread_archive_from'").Scan(&count)
	if count != 0 {
		t.Fatal("archive checkpoint not cleared")
	}
}

func TestPollingClosesLiveArchivedThreadAfterFinalPosts(t *testing.T) {
	a := testApp(t)
	if _, err := a.db.Exec("INSERT INTO settings(key,value) VALUES('thread_modified:43715264','cached archived response')"); err != nil {
		t.Fatal(err)
	}
	f := &threadFetcher{}
	f.client = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		f.last = time.Now().Add(-2 * time.Second)
		body := `[{"threads":[]}]`
		if strings.Contains(r.URL.Path, "/thread/") {
			if r.Header.Get("If-Modified-Since") != "" {
				t.Error("cached archived thread was not refreshed")
			}
			body = `{"posts":[{"no":43715264,"time":100,"archived":1},{"no":43723056,"resto":43715264,"time":200,"com":"final post"}]}`
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	if err := a.pollThreadsWith(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	var state string
	var count int
	a.db.QueryRow("SELECT value FROM settings WHERE key='thread_watch:43715264'").Scan(&state)
	a.db.QueryRow("SELECT count(*) FROM ingest_posts").Scan(&count)
	if state != "closed" || count != 2 {
		t.Fatal(state, count)
	}
}
