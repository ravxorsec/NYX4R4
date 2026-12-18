package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestReconnect(t *testing.T) {
	var online atomic.Bool
	var accepted atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/agents/enroll" {
			io.WriteString(w, `{"agent_id":"one","token":"example"}`)
			return
		}
		if r.Header.Get("X-API-Key") != "example" || !online.Load() {
			w.WriteHeader(503)
			return
		}
		if r.URL.Path == "/api/agents/heartbeat" {
			io.WriteString(w, `{"ok":true}`)
			return
		}
		accepted.Add(1)
		io.WriteString(w, `{"accepted":1}`)
	}))
	defer s.Close()
	ctx := context.Background()
	c := collector{identity: identity{Server: s.URL, Host: "test"}, client: s.Client(), dir: t.TempDir()}
	t.Setenv("NYXARA_ENROLL_TOKEN", "temporary")
	if err := c.enroll(ctx); err != nil {
		t.Fatal(err)
	}
	if c.sample(ctx) == nil {
		t.Fatal("offline send succeeded")
	}
	c.Token = ""
	if err := c.enroll(ctx); err != nil {
		t.Fatal(err)
	}
	online.Store(true)
	if err := c.sample(ctx); err != nil {
		t.Fatal(err)
	}
	paths, _ := filepath.Glob(filepath.Join(c.dir, "sample-*"))
	if len(paths) != 0 || accepted.Load() != 2 {
		t.Fatal("failed replay")
	}
	c.Server = "https://elsewhere.invalid"
	if c.enroll(ctx) == nil {
		t.Fatal("identity reused at new origin")
	}
}
