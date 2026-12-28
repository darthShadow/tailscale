// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package wsconn_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"tailscale.com/net/wsconn"
)

// A peer that sends part of a frame of the wrong type and then goes silent
// must not hold Read: the connection is dropped without waiting for the rest.
func TestReadDropsHalfSentFrameOfWrongType(t *testing.T) {
	const limit = 2 * time.Second

	readErr := make(chan error, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			readErr <- err
			return
		}
		conn := wsconn.NetConn(r.Context(), c, websocket.MessageBinary, r.RemoteAddr)
		_, err = conn.Read(make([]byte, 1))
		readErr <- err
	}))
	t.Cleanup(srv.Close)

	// The client's TCP connection takes what the WebSocket API cannot send:
	// part of a frame.
	var raw net.Conn
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { raw = info.Conn },
	})
	ws, _, err := websocket.Dial(ctx, srv.URL, nil) //nolint:bodyclose // Dial sets resp.Body to nil on success.
	if err != nil {
		t.Fatal(err)
	}
	// Closing the client ends a Read that is still blocked.
	t.Cleanup(func() { _ = ws.CloseNow() })

	// A final text frame that announces 100 bytes and carries 50, masked with
	// a zero key.
	frame := append([]byte{0x81, 0x80 | 100, 0, 0, 0, 0}, make([]byte, 50)...)
	_, err = raw.Write(frame)
	if err != nil {
		t.Fatal(err)
	}

	select {
	case got := <-readErr:
		if got == nil || !strings.Contains(got.Error(), "unexpected frame type") {
			t.Fatalf("Read error = %v, want an unexpected frame type", got)
		}
	case <-time.After(limit):
		t.Fatalf("Read is still waiting for the rest of the frame after %v", limit)
	}

	// The connection is dropped, not left open.
	waitCtx, cancel := context.WithTimeout(t.Context(), limit)
	defer cancel()
	_, _, err = ws.Read(waitCtx)
	if err == nil || waitCtx.Err() != nil {
		t.Fatalf("peer's Read error = %v, want a dropped connection", err)
	}
}
