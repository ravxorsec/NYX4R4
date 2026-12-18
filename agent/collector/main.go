// SPDX-License-Identifier: Apache-2.0
// A small outbound-only collector. It never interprets commands from the server.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"
)

const version = "1.1.0-dev"
const capacity = 256

type identity struct {
	Server string
	Host   string
	ID     string `json:"agent_id"`
	Token  string `json:"token"`
}
type collector struct {
	identity
	client *http.Client
	dir    string
}

func (c *collector) post(ctx context.Context, path string, body []byte, dest any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Server+"/api/"+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Token != "" {
		req.Header.Set("X-API-Key", c.Token)
	}
	res, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("%s returned HTTP %d", path, res.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(dest)
}
func save(name string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(name), ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), name)
}
func (c *collector) enroll(ctx context.Context) error {
	name := filepath.Join(c.dir, "identity.json")
	data, err := os.ReadFile(name)
	var id identity
	if err == nil {
		if json.Unmarshal(data, &id) != nil || id.Server != c.Server || id.Host != c.Host || id.Token == "" || id.ID == "" {
			return errors.New("invalid identity or changed host/server")
		}
		c.identity = id
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	token := os.Getenv("NYXARA_ENROLL_TOKEN")
	os.Unsetenv("NYXARA_ENROLL_TOKEN")
	if token == "" {
		return errors.New("set NYXARA_ENROLL_TOKEN on first start")
	}
	body, _ := json.Marshal(map[string]string{"token": token, "hostname": c.Host, "version": version, "os": runtime.GOOS})
	if err = c.post(ctx, "agents/enroll", body, &id); err != nil {
		return err
	}
	if id.ID == "" || id.Token == "" {
		return errors.New("incomplete enrollment")
	}
	c.ID, c.Token = id.ID, id.Token
	data, _ = json.Marshal(c.identity)
	return save(name, data)
}
func (c *collector) flush(ctx context.Context) error {
	paths, err := filepath.Glob(filepath.Join(c.dir, "sample-*.json"))
	if err != nil {
		return err
	}
	for _, name := range paths {
		body, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		var reply struct{ Accepted int }
		if err = c.post(ctx, "ingest", body, &reply); err != nil {
			return err
		}
		if reply.Accepted != 1 {
			return errors.New("missing ingest acknowledgement")
		}
		if err = os.Remove(name); err != nil {
			return err
		}
	}
	return nil
}
func (c *collector) sample(ctx context.Context) error {
	hb, _ := json.Marshal(map[string]string{"agent_id": c.ID, "version": version})
	var reply struct{ OK bool }
	err := c.post(ctx, "agents/heartbeat", hb, &reply)
	if err == nil && !reply.OK {
		return errors.New("heartbeat rejected")
	}
	if err == nil {
		err = c.flush(ctx)
	}
	paths, e := filepath.Glob(filepath.Join(c.dir, "sample-*.json"))
	if e != nil {
		return e
	}
	if len(paths) >= capacity {
		return errors.New("queue full: sample dropped")
	}
	now := time.Now().UTC()
	data := map[string]any{"host": c.Host, "host.os": runtime.GOOS, "architecture": runtime.GOARCH, "logical_cpus": runtime.NumCPU(), "agent_id": c.ID}
	event := map[string]any{"event_type": "endpoint_inventory", "ts": now.Format(time.RFC3339Nano), "data": data}
	body, _ := json.Marshal(map[string]any{"source": "nyxara-collector", "events": []any{event}})
	name := filepath.Join(c.dir, fmt.Sprintf("sample-%020d.json", now.UnixNano()))
	if e = save(name, body); e != nil {
		return e
	}
	if err != nil {
		return err
	}
	return c.flush(ctx)
}
func run() error {
	server := flag.String("server", "", "HTTPS origin")
	dir := flag.String("state", "", "private state directory")
	ca := flag.String("ca", "", "private CA PEM")
	cert := flag.String("cert", "", "client certificate PEM")
	key := flag.String("key", "", "client key PEM")
	once := flag.Bool("once", false, "collect once")
	flag.Parse()
	u, err := url.Parse(*server)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return errors.New("server must be an HTTPS origin")
	}
	if *dir == "" || strings.ContainsAny(*dir, "*?[]") {
		return errors.New("provide an explicit private state directory")
	}
	if err = os.MkdirAll(*dir, 0700); err != nil {
		return err
	}
	st, err := os.Lstat(*dir)
	if err != nil || !st.IsDir() || runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0 {
		return errors.New("state directory must be private")
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if *ca != "" {
		pem, err := os.ReadFile(*ca)
		if err != nil {
			return err
		}
		config.RootCAs = x509.NewCertPool()
		if !config.RootCAs.AppendCertsFromPEM(pem) {
			return errors.New("invalid CA")
		}
	}
	if *cert != "" || *key != "" {
		pair, err := tls.LoadX509KeyPair(*cert, *key)
		if err != nil {
			return err
		}
		config.Certificates = []tls.Certificate{pair}
	}
	host, err := os.Hostname()
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: config}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	c := collector{identity: identity{Server: "https://" + u.Host, Host: host}, client: client, dir: *dir}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err = c.enroll(ctx); err != nil {
		return err
	}
	for {
		err = c.sample(ctx)
		if *once {
			return err
		}
		if err != nil {
			log.Print(err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Minute):
		}
	}
}
func main() {
	debug.SetMemoryLimit(64 << 20)
	runtime.GOMAXPROCS(1)
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
