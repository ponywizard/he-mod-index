package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBudgetReservationSerializesAcrossDatabaseHandles(t *testing.T) {
	a := testApp(t)
	secondDB, err := openAuditLedger(a.cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer secondDB.Close()
	started, release := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		json.NewEncoder(w).Encode(map[string]any{"status": "completed", "output": []any{map[string]any{"content": []any{map[string]any{"type": "output_text", "text": "{}"}}}}, "usage": map[string]int{"input_tokens": 1, "output_tokens": 1}})
	}))
	defer server.Close()
	first := &modelClient{app: a, model: "gpt-6.2-astra", budget: 50000, maxOutput: 100, endpoint: server.URL, client: server.Client()}
	second := *first
	second.app = &app{db: secondDB, cfg: a.cfg}
	done := make(chan error, 1)
	go func() {
		var out map[string]any
		done <- first.call(context.Background(), "test", "test", map[string]any{}, schemaObject(map[string]any{}), &out)
	}()
	select {
	case <-started:
	case err := <-done:
		t.Fatal("first request did not dispatch", err)
	}
	var out map[string]any
	err = second.call(context.Background(), "test", "test", map[string]any{}, schemaObject(map[string]any{}), &out)
	close(release)
	if err == nil || !strings.Contains(err.Error(), "budget exhausted") {
		t.Fatal("second process exceeded shared reservation", err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	var count int
	a.db.QueryRow("SELECT count(*) FROM ingest_usage").Scan(&count)
	if count != 1 {
		t.Fatal("unexpected reservations", count)
	}
}

func TestIdleAuditWorkerDoesNotAcquireIngestionLock(t *testing.T) {
	a := testApp(t)
	t.Setenv("DATA_DIR", a.cfg.DataDir)
	t.Setenv("OPENAI_KEY", "synthetic-not-used")
	unlock, err := a.ingestionLock()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	// No mod downloads are due, so this invocation cannot contact a provider.
	if err := runAuditPipeline(context.Background(), []string{"--limit", "1", "--budget", "20"}, io.Discard); err != nil {
		t.Fatal("audit blocked by ingestion lock", err)
	}
}
