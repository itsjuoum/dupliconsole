package console

import (
	"bufio"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestEventStreamRequiresAuthAndPushesUpdates(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()

	// Without a session the stream is rejected (so EventSource does not loop
	// forever on a redirect to the login page).
	unauth, err := http.Get(a.url("/events/stream"))
	if err != nil {
		t.Fatal(err)
	}
	unauth.Body.Close()
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated stream status = %d, want 401", unauth.StatusCode)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.url("/events/stream"), nil)
	if err != nil {
		t.Fatal(err)
	}
	respCh := make(chan *http.Response, 1)
	errCh := make(chan error, 1)
	go func() {
		resp, err := a.client.Do(req)
		if err != nil {
			errCh <- err
			return
		}
		respCh <- resp
	}()

	var resp *http.Response
	select {
	case resp = <-respCh:
	case err := <-errCh:
		t.Fatal(err)
	case <-time.After(3 * time.Second):
		t.Fatal("stream did not return headers")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("stream status=%d content-type=%q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}

	scanner := bufio.NewScanner(resp.Body)
	firstLine := make(chan string, 1)
	go func() {
		if scanner.Scan() {
			firstLine <- scanner.Text()
		} else {
			firstLine <- ""
		}
	}()
	select {
	case line := <-firstLine:
		if line != "retry: 3000" {
			t.Fatalf("first SSE line = %q", line)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no initial SSE retry line")
	}

	updates := make(chan bool, 1)
	go func() {
		for scanner.Scan() {
			if scanner.Text() == "event: update" {
				updates <- true
				return
			}
		}
		updates <- false
	}()
	a.app.broker.Publish()
	select {
	case ok := <-updates:
		if !ok {
			t.Fatal("stream ended before an update event")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("update event was not pushed")
	}
	cancel()
}
