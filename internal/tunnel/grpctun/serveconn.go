// Copyright The prometheus-mcp-fleet Authors.
// SPDX-License-Identifier: Apache-2.0

package grpctun

import (
	"context"
	"errors"
	"log/slog"
	"net"

	"google.golang.org/grpc"

	fleetv1 "github.com/jacoknapp/prometheus-mcp-fleet/internal/gen/fleet/v1"
	"github.com/jacoknapp/prometheus-mcp-fleet/internal/tunnel"
)

// DialerConfig configures the spoke side of the tunnel.
//
// It carries no transport settings. Establishing and authenticating the
// connection belongs to the caller — internal/tunnel/wstun does it over a
// WebSocket — and what remains here is only how the spoke behaves once it has
// one.
type DialerConfig struct {
	// Endpoint labels errors so a reconnect loop can log which hub ended. It
	// is not dialled by anything in this package.
	Endpoint string
	// Logger receives connection lifecycle events. Defaults to slog.Default().
	Logger *slog.Logger
	// Generation identifies the spoke's credential generation for this dial.
	// A full Describe reply carries it to the hub's Session.Generation.
	Generation int64
	// Keepalive configures the spoke's HTTP/2 ping enforcement policy. See
	// KeepaliveParams.
	Keepalive KeepaliveParams
	// MaxChunkBytes is the body chunk size. Default and maximum 64 KiB, which
	// is what the proto documents.
	MaxChunkBytes int
	// OnRegistered runs on the ServeConn goroutine once this hub acknowledges
	// adoption. It must return promptly and always finishes before ServeConn.
	OnRegistered func()
}

// ServeConn runs the spoke half of the tunnel over an already-connected,
// already-authenticated net.Conn, until the connection drops or ctx is
// cancelled.
//
// This is the role reversal of ADR-0002: the side that dialled runs the gRPC
// *server*. conn is owned by ServeConn from here on and is closed before it
// returns.
//
// It always returns a non-nil *DialError, even for an orderly remote close. A
// reconnect loop needs something it can log and turn into a metric label, and a
// bare io.EOF is neither; use errors.As to recover the Reason.
func ServeConn(ctx context.Context, conn net.Conn, cfg DialerConfig, h tunnel.Handler) error {
	if conn == nil {
		return dialErr(cfg.Endpoint, ReasonDial, errors.New("conn is required"))
	}
	if h == nil {
		_ = conn.Close()
		return dialErr(cfg.Endpoint, ReasonDial, errors.New("handler is required"))
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	chunk := cfg.MaxChunkBytes
	if chunk <= 0 || chunk > defaultChunkBytes {
		chunk = defaultChunkBytes
	}

	nc := newNotifyConn(conn)
	lis := newOneShotListener(nc)

	srv := grpc.NewServer(
		grpc.KeepaliveEnforcementPolicy(cfg.Keepalive.enforcementPolicy()),
		grpc.KeepaliveParams(cfg.Keepalive.serverParams()),
		grpc.MaxRecvMsgSize(maxCallBytes),
		grpc.MaxSendMsgSize(maxCallBytes),
	)
	var registered chan struct{}
	if cfg.OnRegistered != nil {
		registered = make(chan struct{})
	}
	fleetv1.RegisterSpokeServiceServer(srv, &spokeServer{
		h:          h,
		registered: registered,
		generation: cfg.Generation,
		chunkBytes: chunk,
	})

	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(lis) }()

	var (
		cancelled bool
		// Serve's own error only ever reports the one-shot listener waking
		// up; the real cause is nc.DeathReason() or ctx.Err() below, so it is
		// logged at debug and nothing else.
		serveDone error
	)
serving:
	for {
		select {
		case <-registered:
			cfg.OnRegistered()
			registered = nil
		case serveDone = <-serveErr:
			break serving
		case <-ctx.Done():
			cancelled = true
			// Stop immediately so the hub releases this route on shutdown.
			srv.Stop()
			serveDone = <-serveErr
			break serving
		}
	}
	log.DebugContext(ctx, "spoke tunnel grpc server returned",
		slog.String("endpoint", cfg.Endpoint), slog.Any("error", serveDone))
	_ = lis.Close()
	srv.Stop()
	_ = nc.Close()

	switch {
	case cancelled:
		log.InfoContext(ctx, "spoke tunnel stopped: context cancelled",
			slog.String("endpoint", cfg.Endpoint))
		return dialErr(cfg.Endpoint, ReasonContextCancelled, ctx.Err())
	default:
		// Serve returned because the one-shot listener's second Accept woke up,
		// which only happens when the connection died. The notify wrapper always
		// records that failure before waking Accept.
		reason := nc.DeathReason()
		log.WarnContext(ctx, "spoke tunnel connection closed",
			slog.String("endpoint", cfg.Endpoint), slog.String("reason", reason))
		return dialErr(cfg.Endpoint, ReasonConnClosed, errors.New(reason))
	}
}
