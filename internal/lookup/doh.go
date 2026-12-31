package lookup

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"time"
)

func httpsTransport(ctx context.Context, d *net.Dialer, addr string) *http.Transport {
	return &http.Transport{
		// A one-use DoH session is owned by this query even when
		// net/http detaches the dial context from the request.
		TLSHandshakeTimeout: 3 * time.Second,
		DialContext: func(_ context.Context, network, unused string) (net.Conn, error) {
			conn, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				return nil, err
			}
			if until, ok := ctx.Deadline(); ok {
				if err := conn.SetDeadline(until); err != nil {
					conn.Close()
					return nil, err
				}
			}
			return conn, nil
		},
		DisableKeepAlives: true, DisableCompression: true, ForceAttemptHTTP2: true, MaxResponseHeaderBytes: 16384,
	}
}

func doh(ctx context.Context, ep endpoint, m question, transport http.RoundTripper) ([]byte, error) {
	data := m.pack()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.url, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	const ct = "application/dns-message"
	req.Header.Set("Content-Type", ct)
	req.Header.Set("Accept", ct)
	// RoundTrip sends a single request and never follows redirects.
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || resp.StatusCode != http.StatusOK || mt != ct {
		return nil, errors.New("invalid DNS-over-HTTPS response")
	}
	data, err = io.ReadAll(io.LimitReader(resp.Body, maxPacket+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPacket {
		return nil, errors.New("oversized DNS-over-HTTPS response")
	}
	return data, nil
}
