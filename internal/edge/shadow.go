package edge

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"

	"github.com/zji996/edgefabric/internal/edgeproto"
)

func (e *Engine) startShadowWorkers(ctx context.Context) {
	e.shadowCh = make(chan *edgeproto.ShadowEnvelope, e.cfg.ShadowQueueSize)
	for range e.cfg.ShadowWorkers {
		e.bgWG.Add(1)
		go func() {
			defer e.bgWG.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case env, ok := <-e.shadowCh:
					if !ok {
						return
					}
					e.processShadowEnvelope(ctx, env)
				}
			}
		}()
	}
}

func (e *Engine) serveShadowListener(ctx context.Context, ln net.Listener) {
	defer e.bgWG.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			continue
		}
		e.bgWG.Add(1)
		go func(c net.Conn) {
			defer e.bgWG.Done()
			defer c.Close()
			e.handleShadowConn(ctx, c)
		}(conn)
	}
}

func (e *Engine) handleShadowConn(ctx context.Context, conn net.Conn) {
	// Close conn if engine context is cancelled so ReadShadowEnvelope unblocks.
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()
	defer close(done)

	for {
		env, err := edgeproto.ReadShadowEnvelope(conn, e.cfg.ShadowMaxBodyBytes)
		if err != nil {
			return
		}
		e.enqueueShadow(env)
	}
}

// enqueueShadow attempts a strictly non-blocking enqueue into the bounded shadow
// pipeline. When memory or queue limits are exceeded, the envelope is dropped
// immediately without blocking the caller (§6.1).
func (e *Engine) enqueueShadow(env *edgeproto.ShadowEnvelope) {
	if env == nil {
		return
	}
	cost := int64(len(env.Body))
	if cost <= 0 {
		cost = 1
	}
	if e.shadowUsed.Add(cost) > e.cfg.ShadowMaxMemory {
		e.shadowUsed.Add(-cost)
		e.shadowDropped.Add(1)
		return
	}

	select {
	case e.shadowCh <- env:
	default:
		e.shadowUsed.Add(-cost)
		e.shadowDropped.Add(1)
	}
}

func (e *Engine) processShadowEnvelope(ctx context.Context, env *edgeproto.ShadowEnvelope) {
	cost := int64(len(env.Body))
	if cost <= 0 {
		cost = 1
	}
	defer e.shadowUsed.Add(-cost)

	binding, ok := e.registry.Lookup(env.Host)
	if !ok {
		e.shadowDropped.Add(1)
		return
	}
	carrier, err := e.pool.Pick(binding.NodeID)
	if err != nil {
		e.shadowDropped.Add(1)
		return
	}
	ns, ok := e.GetNodeState(binding.NodeID)
	if !ok {
		e.shadowDropped.Add(1)
		return
	}

	body := env.Body
	if binding.Route.Images == edgeproto.ImageWebP && ns.WebP != nil {
		imgCtx := ctx
		var imgCancel context.CancelFunc
		if binding.Route.ImagesWait > 0 {
			imgCtx, imgCancel = context.WithTimeout(ctx, binding.Route.ImagesWait)
		}
		body = ns.WebP.Process(imgCtx, body)
		if imgCancel != nil {
			imgCancel()
		}
	}

	method := env.Method
	if method == "" {
		method = http.MethodPost
	}
	path := env.Path
	if path == "" {
		path = "/"
	}

	stream, earlyResp, _, err := e.sendEDG2Stream(
		ctx,
		method,
		env.Host,
		path,
		env.RawQuery,
		"HTTP/1.1",
		env.Headers,
		binding,
		carrier,
		ns,
		effectivePolicy{},
		body,
		"",
		true, // shadow
		nil,  // shadow uses its own bounded shadowMaxMemory budget
	)
	if err != nil {
		e.shadowErrors.Add(1)
		return
	}
	defer stream.Close()

	// Wait for ResponseHead (if not received early) and drain/discard simulated SSE response.
	if earlyResp == nil {
		if _, err := recvResponseHead(ctx, stream); err != nil {
			e.shadowErrors.Add(1)
			return
		}
	}
	_, _ = io.Copy(io.Discard, stream)
	e.shadowSent.Add(1)
}
