package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/zji996/edgefabric/internal/edgeproto"
	"gopkg.in/yaml.v3"
)

const (
	defaultDialConnectTimeout = 15 * time.Second
	maxDialErrBodyBytes       = 512
	dialShutdownGracePeriod   = 5 * time.Second
)

type dialYAMLConfig struct {
	URL                string `yaml:"url"`
	ClientID           string `yaml:"client_id"`
	Target             string `yaml:"target"`
	KeyFile            string `yaml:"key_file"`
	Listen             string `yaml:"listen"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify"`
	ConnectTimeout     string `yaml:"connect_timeout"`
	SkipKeyPermCheck   bool   `yaml:"skip_key_perm_check"`
}

type dialRuntimeConfig struct {
	URL                string
	ParsedURL          *url.URL
	ClientID           string
	Target             string
	KeyFile            string
	Listen             string
	InsecureSkipVerify bool
	ConnectTimeout     time.Duration
	SkipKeyPermCheck   bool
}

func defaultDialClientID() string {
	host, err := os.Hostname()
	if err != nil {
		return "dial-client"
	}
	var b strings.Builder
	for i := 0; i < len(host); i++ {
		c := host[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "._-")
	if len(s) > 64 {
		s = s[:64]
	}
	if s == "" || edgeproto.ValidateNodeID(s) != nil {
		return "dial-client"
	}
	return s
}

func parseDialConfig(args []string) (*dialRuntimeConfig, bool, error) {
	fs := flag.NewFlagSet("dial", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		configPath         string
		rawURL             string
		clientID           string
		target             string
		keyFile            string
		listenAddr         string
		insecureSkipVerify bool
		connectTimeoutRaw  string
		skipKeyPermCheck   bool
	)

	fs.StringVar(&configPath, "config", "", "path to dial.yaml config file")
	fs.StringVar(&rawURL, "url", "", "Edge Named TCP Dial endpoint URL (https://... or http://...)")
	fs.StringVar(&clientID, "client-id", "", "client identifier for HMAC signing (defaults to sanitized hostname)")
	fs.StringVar(&target, "target", "", "named TCP route target allowed on Edge (e.g. home-ssh)")
	fs.StringVar(&keyFile, "key-file", "", "path to dial HMAC keyring file (mode 0600)")
	fs.StringVar(&listenAddr, "listen", "", "optional local TCP listen address (e.g. 127.0.0.1:2222); empty uses stdio ProxyCommand mode")
	fs.BoolVar(&insecureSkipVerify, "insecure-skip-verify", false, "skip TLS certificate verification (for self-signed/IP testing only)")
	fs.StringVar(&connectTimeoutRaw, "connect-timeout", "", "handshake and 200 OK header timeout (default 15s)")
	fs.BoolVar(&skipKeyPermCheck, "skip-key-perm-check", false, "skip 0600 permission check on key file (tests only)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, true, nil
		}
		return nil, false, err
	}

	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		setFlags[f.Name] = true
	})

	var yc dialYAMLConfig
	if configPath != "" {
		raw, err := os.ReadFile(configPath)
		if err != nil {
			return nil, false, fmt.Errorf("read config %q: %w", configPath, err)
		}
		if err := yaml.Unmarshal(raw, &yc); err != nil {
			return nil, false, fmt.Errorf("parse config %q: %w", configPath, err)
		}
	}

	// Overlay explicit CLI flags onto YAML values.
	if setFlags["url"] {
		yc.URL = rawURL
	}
	if setFlags["client-id"] {
		yc.ClientID = clientID
	}
	if setFlags["target"] {
		yc.Target = target
	}
	if setFlags["key-file"] {
		yc.KeyFile = keyFile
	}
	if setFlags["listen"] {
		yc.Listen = listenAddr
	}
	if setFlags["insecure-skip-verify"] {
		yc.InsecureSkipVerify = insecureSkipVerify
	}
	if setFlags["connect-timeout"] {
		yc.ConnectTimeout = connectTimeoutRaw
	}
	if setFlags["skip-key-perm-check"] {
		yc.SkipKeyPermCheck = skipKeyPermCheck
	}

	cfg, err := validateDialConfig(yc)
	if err != nil {
		return nil, false, err
	}
	return cfg, false, nil
}

func validateDialConfig(yc dialYAMLConfig) (*dialRuntimeConfig, error) {
	uStr := strings.TrimSpace(yc.URL)
	if uStr == "" {
		return nil, errors.New("-url (or url in config) is required")
	}
	lowerURL := strings.ToLower(uStr)
	if strings.HasPrefix(lowerURL, "udp://") || strings.HasPrefix(lowerURL, "quic://") || strings.HasPrefix(lowerURL, "http3://") {
		return nil, fmt.Errorf("unsupported url scheme %q (UDP/QUIC is prohibited)", uStr)
	}
	parsedURL, err := url.Parse(uStr)
	if err != nil {
		return nil, fmt.Errorf("parse url %q: %w", uStr, err)
	}
	scheme := strings.ToLower(parsedURL.Scheme)
	if scheme != "https" && scheme != "http" {
		return nil, fmt.Errorf("url %q must use https:// or http:// scheme", uStr)
	}
	if parsedURL.Host == "" {
		return nil, fmt.Errorf("url %q is missing host", uStr)
	}
	if parsedURL.Path == "" || parsedURL.Path == "/" {
		return nil, fmt.Errorf("url %q must include the Edge dial path (e.g. /api/v1/_sync/dial)", uStr)
	}

	cid := strings.TrimSpace(yc.ClientID)
	if cid == "" {
		cid = defaultDialClientID()
	}
	if err := edgeproto.ValidateNodeID(cid); err != nil {
		return nil, fmt.Errorf("invalid client_id %q: %w", cid, err)
	}

	tgt := strings.TrimSpace(yc.Target)
	if tgt == "" {
		return nil, errors.New("-target (or target in config) is required")
	}
	if err := edgeproto.ValidateTCPRouteName(tgt); err != nil {
		return nil, fmt.Errorf("invalid target %q (only named allowlist routes are permitted): %w", tgt, err)
	}

	kf := strings.TrimSpace(yc.KeyFile)
	if kf == "" {
		return nil, errors.New("-key-file (or key_file in config) is required")
	}

	listen := strings.TrimSpace(yc.Listen)
	if listen != "" {
		netw, addr, err := parseListenAddr(listen)
		if err != nil {
			return nil, fmt.Errorf("listen: %w", err)
		}
		if netw != "tcp" {
			return nil, fmt.Errorf("listen %q must be a TCP host:port address", listen)
		}
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return nil, fmt.Errorf("listen %q must be host:port: %w", listen, err)
		}
		listen = addr
	}

	connectTimeout := defaultDialConnectTimeout
	if raw := strings.TrimSpace(yc.ConnectTimeout); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return nil, fmt.Errorf("parse connect_timeout %q: %w", raw, err)
		}
		if d <= 0 {
			return nil, fmt.Errorf("connect_timeout %q must be > 0", raw)
		}
		connectTimeout = d
	}

	return &dialRuntimeConfig{
		URL:                uStr,
		ParsedURL:          parsedURL,
		ClientID:           cid,
		Target:             tgt,
		KeyFile:            kf,
		Listen:             listen,
		InsecureSkipVerify: yc.InsecureSkipVerify,
		ConnectTimeout:     connectTimeout,
		SkipKeyPermCheck:   yc.SkipKeyPermCheck,
	}, nil
}

func newDialTransport(scheme string, insecureSkipVerify bool, connectTimeout time.Duration) *http.Transport {
	dialer := &net.Dialer{
		Timeout:   connectTimeout,
		KeepAlive: 30 * time.Second,
	}
	tr := &http.Transport{
		DialContext:           dialer.DialContext,
		ResponseHeaderTimeout: connectTimeout,
		DisableCompression:    true,
		ForceAttemptHTTP2:     true,
		HTTP2: &http.HTTP2Config{
			MaxReceiveBufferPerConnection: 32 << 20,
			MaxReceiveBufferPerStream:     16 << 20,
			SendPingTimeout:               60 * time.Second,
			PingTimeout:                   15 * time.Second,
		},
	}
	var protos http.Protocols
	protos.SetHTTP1(false)
	switch strings.ToLower(scheme) {
	case "https":
		protos.SetHTTP2(true)
		tr.TLSClientConfig = &tls.Config{
			MinVersion:         tls.VersionTLS13,
			NextProtos:         []string{"h2"},
			InsecureSkipVerify: insecureSkipVerify, //nolint:gosec // explicit opt-in for self-signed/IP testing
		}
	case "http":
		protos.SetUnencryptedHTTP2(true)
	}
	tr.Protocols = &protos
	return tr
}

type dialClient struct {
	cfg     *dialRuntimeConfig
	keys    *edgeproto.KeyRing
	keyOpts *edgeproto.KeyFileOptions
	httpCli *http.Client
	tr      *http.Transport
	logger  *slog.Logger
}

func newDialClient(cfg *dialRuntimeConfig, keys *edgeproto.KeyRing, keyOpts *edgeproto.KeyFileOptions, logger *slog.Logger) *dialClient {
	tr := newDialTransport(cfg.ParsedURL.Scheme, cfg.InsecureSkipVerify, cfg.ConnectTimeout)
	return &dialClient{
		cfg:     cfg,
		keys:    keys,
		keyOpts: keyOpts,
		httpCli: &http.Client{Transport: tr},
		tr:      tr,
		logger:  logger,
	}
}

func (c *dialClient) CloseIdleConnections() {
	c.tr.CloseIdleConnections()
}

// openStream establishes a full-duplex HTTP/2 Named TCP Dial stream.
// The caller owns closing both the returned PipeWriter and ReadCloser and invoking cancel.
func (c *dialClient) openStream(ctx context.Context) (*io.PipeWriter, io.ReadCloser, context.CancelFunc, error) {
	secret := c.keys.Current()
	if len(secret) == 0 {
		return nil, nil, nil, errors.New("dial keyring has no active key")
	}

	streamCtx, streamCancel := context.WithCancel(ctx)
	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(streamCtx, http.MethodPost, c.cfg.URL, pr)
	if err != nil {
		streamCancel()
		_ = pw.Close()
		_ = pr.Close()
		return nil, nil, nil, fmt.Errorf("build dial request: %w", err)
	}
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/octet-stream")

	if err := edgeproto.SignDialRequest(req, c.cfg.ClientID, c.cfg.Target, secret, time.Now()); err != nil {
		streamCancel()
		_ = pw.Close()
		_ = pr.Close()
		return nil, nil, nil, fmt.Errorf("sign dial request: %w", err)
	}

	// Go's Transport.ResponseHeaderTimeout does not fire while a streaming
	// request body (io.Pipe) remains open; enforce ConnectTimeout explicitly
	// until response headers arrive, then disarm for unlimited SSH lifetimes.
	var hsTimer *time.Timer
	var timedOut atomic.Bool
	if c.cfg.ConnectTimeout > 0 {
		hsTimer = time.AfterFunc(c.cfg.ConnectTimeout, func() {
			timedOut.Store(true)
			streamCancel()
			_ = pw.Close()
		})
	}

	resp, err := c.httpCli.Do(req)
	if hsTimer != nil {
		hsTimer.Stop()
	}
	if err != nil {
		streamCancel()
		_ = pw.Close()
		_ = pr.Close()
		if timedOut.Load() {
			return nil, nil, nil, fmt.Errorf("dial %s: connect timeout (%s)", c.cfg.ParsedURL.Host, c.cfg.ConnectTimeout)
		}
		return nil, nil, nil, fmt.Errorf("dial %s: %w", c.cfg.ParsedURL.Host, err)
	}
	if timedOut.Load() {
		streamCancel()
		_ = pw.Close()
		_ = resp.Body.Close()
		return nil, nil, nil, fmt.Errorf("dial %s: connect timeout (%s)", c.cfg.ParsedURL.Host, c.cfg.ConnectTimeout)
	}

	if resp.StatusCode != http.StatusOK {
		// Close request body first so HTTP/2 reverse proxies (e.g. Caddy) can finish the error stream.
		_ = pw.Close()
		msg := readDialErrorSnippet(resp.Body, maxDialErrBodyBytes, 500*time.Millisecond)
		streamCancel()
		if resp.StatusCode == http.StatusTooManyRequests {
			if ra := strings.TrimSpace(resp.Header.Get("Retry-After")); ra != "" {
				if msg != "" {
					return nil, nil, nil, fmt.Errorf("dial rejected: HTTP %d (Retry-After=%s): %s", resp.StatusCode, ra, msg)
				}
				return nil, nil, nil, fmt.Errorf("dial rejected: HTTP %d (Retry-After=%s)", resp.StatusCode, ra)
			}
		}
		if msg != "" {
			return nil, nil, nil, fmt.Errorf("dial rejected: HTTP %d: %s", resp.StatusCode, msg)
		}
		return nil, nil, nil, fmt.Errorf("dial rejected: HTTP %d", resp.StatusCode)
	}

	return pw, resp.Body, streamCancel, nil
}

func readDialErrorSnippet(rc io.ReadCloser, maxBytes int, timeout time.Duration) string {
	ch := make(chan []byte, 1)
	go func() {
		buf := make([]byte, maxBytes)
		var total int
		for total == 0 {
			n, err := rc.Read(buf[total:])
			total += n
			if err != nil {
				break
			}
		}
		ch <- buf[:total]
	}()
	select {
	case data := <-ch:
		_ = rc.Close()
		return strings.TrimSpace(string(data))
	case <-time.After(timeout):
		_ = rc.Close()
		data := <-ch
		return strings.TrimSpace(string(data))
	}
}

// runStdio bridges stdin/stdout over a single HTTP/2 dial stream (SSH ProxyCommand mode).
func (c *dialClient) runStdio(ctx context.Context, stdin io.Reader, stdout io.Writer) error {
	pw, respBody, streamCancel, err := c.openStream(ctx)
	if err != nil {
		return err
	}
	defer streamCancel()
	defer respBody.Close()

	// Forward stdin -> pw in a background goroutine.
	// On stdin EOF, close pw to propagate HTTP/2 END_STREAM (Edge stream.CloseWrite()),
	// while continuing to drain respBody -> stdout until remote EOF.
	go func() {
		_, _ = io.Copy(pw, stdin)
		_ = pw.Close()
	}()

	_, downErr := io.Copy(stdout, respBody)
	_ = pw.Close()
	if downErr != nil && ctx.Err() == nil {
		return downErr
	}
	return nil
}

// runListen accepts local TCP connections and bridges each over an independent HTTP/2 dial stream.
func (c *dialClient) runListen(ctx context.Context, ln net.Listener) error {
	connCtx, cancelConns := context.WithCancel(context.Background())
	defer cancelConns()

	var wg sync.WaitGroup

	// Close listener when ctx is cancelled (SIGINT/SIGTERM).
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			c.logger.Warn("dial listen accept error", "err", err)
			continue
		}
		wg.Add(1)
		go func(tc net.Conn) {
			defer wg.Done()
			c.handleLocalConn(connCtx, tc)
		}(conn)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(dialShutdownGracePeriod):
		cancelConns()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
	return nil
}

func (c *dialClient) handleLocalConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	pw, respBody, streamCancel, err := c.openStream(ctx)
	if err != nil {
		c.logger.Warn("dial stream open failed", "remote", conn.RemoteAddr().String(), "target", c.cfg.Target, "err", err)
		return
	}
	defer streamCancel()
	defer respBody.Close()

	connDone := make(chan struct{})
	defer close(connDone)
	go func() {
		select {
		case <-ctx.Done():
			_ = pw.Close()
			_ = conn.Close()
		case <-connDone:
		}
	}()

	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		_, _ = io.Copy(pw, conn)
		_ = pw.Close()
	}()

	_, downErr := io.Copy(conn, respBody)
	if downErr == nil {
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	} else {
		_ = pw.Close()
		_ = conn.Close()
	}
	<-upDone
}

func runDial(args []string) error {
	cfg, isHelp, err := parseDialConfig(args)
	if err != nil {
		return err
	}
	if isHelp {
		return nil
	}

	keyOpts := &edgeproto.KeyFileOptions{SkipPermCheck: cfg.SkipKeyPermCheck}
	keys, err := edgeproto.LoadKeyRing(cfg.KeyFile, keyOpts)
	if err != nil {
		return fmt.Errorf("load key-file %q: %w", cfg.KeyFile, err)
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cli := newDialClient(cfg, keys, keyOpts, logger)
	defer cli.CloseIdleConnections()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if cfg.Listen == "" {
		// Stdio ProxyCommand mode: keep stderr quiet on success; cancel on SIGINT/SIGTERM.
		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		defer signal.Stop(sigCh)
		go func() {
			select {
			case <-sigCh:
				cancel()
			case <-ctx.Done():
			}
		}()
		return cli.runStdio(ctx, os.Stdin, os.Stdout)
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen %q: %w", cfg.Listen, err)
	}
	logger.Info("edgefabric dial listener started",
		"pid", os.Getpid(),
		"listen", ln.Addr().String(),
		"target", cfg.Target,
		"url", cfg.URL,
	)

	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	go func() {
		for {
			select {
			case sig := <-sigCh:
				switch sig {
				case syscall.SIGHUP:
					if err := keys.ReloadFile(cfg.KeyFile, keyOpts); err != nil {
						logger.Error("dial keyring reload failed; keeping previous keys", "err", err)
					} else {
						logger.Info("dial keyring reloaded", "has_next", keys.HasNext())
					}
				case syscall.SIGINT, syscall.SIGTERM:
					logger.Info("dial listener shutting down", "signal", sig.String())
					cancel()
					return
				}
			case <-ctx.Done():
				return
			}
		}
	}()

	return cli.runListen(ctx, ln)
}
