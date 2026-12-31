// Package ss accepts classic AEAD Shadowsocks TCP connections. DNS, access
// policy, and the outbound socket are all the responsibility of the dialer.
package ss

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

type Server struct {
	key    []byte
	dial   func(context.Context, string, uint16) (net.Conn, error)
	slots  chan struct{}
	idle   time.Duration
	recent replayWindow
}

// New accepts the two supported classic AES-GCM methods only.
func New(cipherName, password string, maxClients int, idle time.Duration, dial func(context.Context, string, uint16) (net.Conn, error)) (*Server, error) {
	if maxClients < 1 || idle <= 0 || dial == nil {
		return nil, errors.New("ss: invalid limits or missing dialer")
	}
	key, err := masterKey(cipherName, password)
	if err != nil {
		return nil, err
	}
	return &Server{key: key, dial: dial, slots: make(chan struct{}, maxClients), idle: idle}, nil
}

// Serve takes ownership of ln and waits for active tunnels to exit on cancellation.
func (s *Server) Serve(parent context.Context, ln net.Listener) error {
	if ln == nil {
		return errors.New("ss: nil listener")
	}
	ctx, cancel := context.WithCancel(parent)
	var workers sync.WaitGroup
	interrupt := context.AfterFunc(ctx, func() { ln.Close() })
	defer func() {
		if interrupt() {
			ln.Close()
		}
		cancel()
		workers.Wait()
	}()
	for {
		raw, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case s.slots <- struct{}{}:
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() { <-s.slots }()
				s.handle(ctx, raw)
			}()
		default:
			raw.Close()
		}
	}
}

func (s *Server) handle(ctx context.Context, raw net.Conn) {
	defer raw.Close()
	cancelRaw := context.AfterFunc(ctx, func() { raw.Close() })
	defer cancelRaw()
	if raw.SetReadDeadline(time.Now().Add(min(10*time.Second, s.idle))) != nil {
		return
	}
	stream := newStream(raw, s.key, &s.recent)
	host, port, err := readTarget(stream)
	if err != nil || ctx.Err() != nil {
		return
	}
	if raw.SetReadDeadline(time.Time{}) != nil {
		return
	}
	dialCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	remote, err := s.dial(dialCtx, host, port)
	cancel()
	if err != nil || remote == nil {
		if remote != nil {
			remote.Close()
		}
		return
	}
	defer remote.Close()
	cancelRemote := context.AfterFunc(ctx, func() { remote.Close() })
	defer cancelRemote()
	relay(raw, stream, remote, s.idle)
}

// Any successful transfer in either direction keeps the whole tunnel alive.
// A large download need not be accompanied by regular client writes.
type activeWriter struct {
	dst   io.Writer
	timer *time.Timer
	idle  time.Duration
}

func (w activeWriter) Write(p []byte) (int, error) {
	n, err := w.dst.Write(p)
	if n > 0 {
		w.timer.Reset(w.idle)
	}
	return n, err
}

func relay(raw, stream, remote net.Conn, idle time.Duration) {
	abort := sync.OnceFunc(func() { raw.Close(); remote.Close() })
	timer := time.AfterFunc(idle, abort)
	defer timer.Stop()
	copyHalf := func(dst io.Writer, underlying net.Conn, src io.Reader) {
		_, err := io.Copy(activeWriter{dst, timer, idle}, src)
		// EOF may only be the end of a request body. Preserve the response.
		half, ok := underlying.(interface{ CloseWrite() error })
		if err != nil || !ok || half.CloseWrite() != nil {
			abort()
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyHalf(remote, remote, stream)
	}()
	copyHalf(stream, raw, remote)
	<-done
}
