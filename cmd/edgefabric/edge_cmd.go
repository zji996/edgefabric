package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/zji996/edgefabric/pkg/edg2"
	"github.com/zji996/edgefabric/internal/edge"
	"github.com/zji996/edgefabric/internal/edgeproto"
	"github.com/zji996/edgefabric/pkg/webpstage"
	"gopkg.in/yaml.v3"
)

type edgeYAMLConfig struct {
	FrontListen         string                   `yaml:"front_listen"`
	TunnelListen        string                   `yaml:"tunnel_listen"`
	TCPListeners        []edge.TCPListenerConfig `yaml:"tcp_listeners"`
	TunnelPath          string                   `yaml:"tunnel_path"`
	TunnelTLSCert       string `yaml:"tunnel_tls_cert"`
	TunnelTLSKey        string `yaml:"tunnel_tls_key"`
	KeyFile             string `yaml:"key_file"`
	AdminSock           string `yaml:"admin_sock"`
	ShadowSock          string `yaml:"shadow_sock"`
	ExposeReadyzOnFront bool   `yaml:"expose_readyz_on_front"`
	ReadyzPath          string `yaml:"readyz_path"`
	ReadyzToken         string `yaml:"readyz_token"`
	IndexMiB            int64  `yaml:"index_mib"`
	RecipeMiB           int64  `yaml:"recipe_mib"`
	InflightMiB         int64  `yaml:"inflight_mib"`
	WebPMode            string `yaml:"webp_mode"`
	WebPQuality         int    `yaml:"webp_quality"`
	WebPWorkers         int    `yaml:"webp_workers"`
	WebPWait            string `yaml:"webp_wait"`
	WebPCacheMiB        int64  `yaml:"webp_cache_mib"`
	MemLimitMiB         int64  `yaml:"mem_limit_mib"`
	OOMScoreAdj         int    `yaml:"oom_score_adj"`
	DrainTimeout        string `yaml:"drain_timeout"`
	NodeIdleTTL         string `yaml:"node_idle_ttl"`
	BodyReadTimeout     string `yaml:"body_read_timeout"`
	MaxBodyReadDuration string `yaml:"max_body_read_duration"`
	EDG2AckTimeout      string `yaml:"edg2_ack_timeout"`
	StrictDedup         bool   `yaml:"strict_dedup"`
	OnDedupBypass       string `yaml:"on_dedup_bypass"`
	MaxPlainBypassKiB   *int   `yaml:"max_plain_bypass_kib"`
	MaxZstdBypassMiB    *int   `yaml:"max_zstd_bypass_mib"`
	RetryAfterSeconds   *int   `yaml:"retry_after_seconds"`
	SkipKeyPermCheck    bool   `yaml:"skip_key_perm_check"`

	DialPath           string   `yaml:"dial_path"`
	DialKeyFile        string   `yaml:"dial_key_file"`
	DialAllowedRoutes  []string `yaml:"dial_allowed_routes"`
	DialRateLimitKiBPS int64    `yaml:"dial_rate_limit_kibps"`
	DialBurstKiB       int64    `yaml:"dial_burst_kib"`
	DialQuotaMiB       int64    `yaml:"dial_quota_mib"`
	DialQuotaWindow    string   `yaml:"dial_quota_window"`
	DialMaxConns       int      `yaml:"dial_max_conns"`
	DialIdleTimeout    string   `yaml:"dial_idle_timeout"`
	DialCoalesceDelay  string   `yaml:"dial_coalesce_delay"`
}

type parsedEdgeDialConfig struct {
	DialPath                 string
	DialKeys                 *edgeproto.KeyRing
	DialAllowedRoutes        []string
	DialRateLimitBytesPerSec int64
	DialBurstBytes           int64
	DialQuotaBytes           int64
	DialQuotaWindow          time.Duration
	DialMaxConns             int
	DialIdleTimeout          time.Duration
	DialCoalesceDelay        time.Duration
}

func scaleSignedShift(val int64, shift uint) int64 {
	if val < 0 {
		return -1
	}
	if val == 0 {
		return 0
	}
	return val << shift
}

func parseEdgeDialConfig(yc *edgeYAMLConfig, keyOpts *edgeproto.KeyFileOptions) (parsedEdgeDialConfig, error) {
	var out parsedEdgeDialConfig

	dialPath := strings.TrimSpace(yc.DialPath)
	dialKeyFile := strings.TrimSpace(yc.DialKeyFile)
	if (dialPath == "") != (dialKeyFile == "") {
		return out, errors.New("dial_path and dial_key_file must both be configured when enabling Named TCP Dial")
	}

	tunnelPath := strings.TrimSpace(yc.TunnelPath)
	if tunnelPath == "" {
		tunnelPath = edge.DefaultTunnelPath
	}
	if dialPath != "" {
		if !strings.HasPrefix(dialPath, "/") {
			return out, fmt.Errorf("dial_path %q must start with '/'", dialPath)
		}
		if dialPath == tunnelPath {
			return out, fmt.Errorf("dial_path %q must not equal tunnel_path %q", dialPath, tunnelPath)
		}
	}

	for i, name := range yc.DialAllowedRoutes {
		if err := edgeproto.ValidateTCPRouteName(name); err != nil {
			return out, fmt.Errorf("dial_allowed_routes[%d]: %w", i, err)
		}
	}

	if raw := strings.TrimSpace(yc.DialQuotaWindow); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return out, fmt.Errorf("parse dial_quota_window %q: %w", raw, err)
		}
		if d <= 0 {
			return out, fmt.Errorf("dial_quota_window %q must be > 0", raw)
		}
		out.DialQuotaWindow = d
	}
	if raw := strings.TrimSpace(yc.DialIdleTimeout); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return out, fmt.Errorf("parse dial_idle_timeout %q: %w", raw, err)
		}
		out.DialIdleTimeout = d
	}
	if raw := strings.TrimSpace(yc.DialCoalesceDelay); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return out, fmt.Errorf("parse dial_coalesce_delay %q: %w", raw, err)
		}
		out.DialCoalesceDelay = d
	}

	if dialKeyFile != "" {
		dialKeys, err := edgeproto.LoadKeyRing(dialKeyFile, keyOpts)
		if err != nil {
			return out, fmt.Errorf("load dial_key_file %q: %w", dialKeyFile, err)
		}
		out.DialKeys = dialKeys
	}

	out.DialPath = dialPath
	if len(yc.DialAllowedRoutes) > 0 {
		out.DialAllowedRoutes = append([]string(nil), yc.DialAllowedRoutes...)
	}
	out.DialRateLimitBytesPerSec = scaleSignedShift(yc.DialRateLimitKiBPS, 10)
	out.DialBurstBytes = scaleSignedShift(yc.DialBurstKiB, 10)
	out.DialQuotaBytes = scaleSignedShift(yc.DialQuotaMiB, 20)
	out.DialMaxConns = yc.DialMaxConns
	return out, nil
}

func parseListenAddr(raw string) (network, addr string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", nil
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "udp://") || strings.HasPrefix(lower, "quic://") || strings.HasPrefix(lower, "http3://") {
		return "", "", fmt.Errorf("unsupported transport %q (UDP/QUIC is prohibited)", raw)
	}
	if strings.HasPrefix(raw, "unix://") {
		p := strings.TrimPrefix(raw, "unix://")
		if p == "" {
			return "", "", fmt.Errorf("empty unix socket path in %q", raw)
		}
		return "unix", p, nil
	}
	if strings.HasPrefix(raw, "unix:") {
		p := strings.TrimPrefix(raw, "unix:")
		if p == "" {
			return "", "", fmt.Errorf("empty unix socket path in %q", raw)
		}
		return "unix", p, nil
	}
	return "tcp", raw, nil
}

func parseNodeIdleTTL(raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("parse node_idle_ttl %q: %w", raw, err)
	}
	return d, nil
}

func runEdge(args []string) error {
	fs := flag.NewFlagSet("edge", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		configPath          string
		frontListen         string
		tunnelListen        string
		tunnelPath          string
		tunnelTLSCert       string
		tunnelTLSKey        string
		keyFile             string
		adminSock           string
		shadowSock          string
		exposeReadyzOnFront bool
		readyzPath          string
		readyzToken         string
		indexMiB            int64
		recipeMiB           int64
		inflightMiB         int64
		webpCacheMiB        int64
		memLimitMiB         int64
		skipKeyPermCheck    bool
	)

	fs.StringVar(&configPath, "config", "", "path to edge.yaml config file")
	fs.StringVar(&frontListen, "front-listen", "", "front business listener (unix:///path or host:port)")
	fs.StringVar(&tunnelListen, "tunnel-listen", "", "carrier tunnel listener (unix:///path or host:port)")
	fs.StringVar(&tunnelPath, "tunnel-path", edge.DefaultTunnelPath, "HTTP POST path for Carrier connections")
	fs.StringVar(&tunnelTLSCert, "tunnel-tls-cert", "", "TLS certificate path for direct TLS 1.3 tunnel listener")
	fs.StringVar(&tunnelTLSKey, "tunnel-tls-key", "", "TLS private key path for direct TLS 1.3 tunnel listener")
	fs.StringVar(&keyFile, "key-file", "", "path to HMAC keyring file (mode 0600)")
	fs.StringVar(&adminSock, "admin-sock", "", "path to local admin UDS (/healthz, /readyz, /stats, /upgrade)")
	fs.StringVar(&shadowSock, "shadow-sock", "", "path to read-only shadow UDS receiver")
	fs.BoolVar(&exposeReadyzOnFront, "expose-readyz-on-front", false, "expose readiness probe on Front listener")
	fs.StringVar(&readyzPath, "readyz-path", edge.DefaultReadyzPath, "HTTP path for Front readiness probe")
	fs.StringVar(&readyzToken, "readyz-token", "", "optional token required for Front /readyz (Bearer or X-Edge-Readyz-Token)")
	fs.Int64Var(&indexMiB, "index-mib", 0, "per-node EDG2 encoder index budget in MiB")
	fs.Int64Var(&recipeMiB, "recipe-mib", 0, "per-node EDG2 recipe index budget in MiB")
	fs.Int64Var(&inflightMiB, "inflight-mib", 0, "global EDG2 in-flight body memory limit in MiB")
	fs.Int64Var(&webpCacheMiB, "webp-cache-mib", 0, "per-node WebP transcoding cache budget in MiB")
	fs.Int64Var(&memLimitMiB, "mem-limit-mib", 0, "Go soft memory limit (GOMEMLIMIT) in MiB")
	fs.BoolVar(&skipKeyPermCheck, "skip-key-perm-check", false, "skip 0600 permission check on key file (tests only)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		setFlags[f.Name] = true
	})

	var yc edgeYAMLConfig
	if configPath != "" {
		raw, err := os.ReadFile(configPath)
		if err != nil {
			return fmt.Errorf("read config %q: %w", configPath, err)
		}
		if err := yaml.Unmarshal(raw, &yc); err != nil {
			return fmt.Errorf("parse config %q: %w", configPath, err)
		}
	}

	// Overlay explicit CLI flags onto YAML values.
	if setFlags["front-listen"] {
		yc.FrontListen = frontListen
	}
	if setFlags["tunnel-listen"] {
		yc.TunnelListen = tunnelListen
	}
	if setFlags["tunnel-path"] || yc.TunnelPath == "" {
		if setFlags["tunnel-path"] {
			yc.TunnelPath = tunnelPath
		} else if yc.TunnelPath == "" {
			yc.TunnelPath = edge.DefaultTunnelPath
		}
	}
	if setFlags["tunnel-tls-cert"] {
		yc.TunnelTLSCert = tunnelTLSCert
	}
	if setFlags["tunnel-tls-key"] {
		yc.TunnelTLSKey = tunnelTLSKey
	}
	if setFlags["key-file"] {
		yc.KeyFile = keyFile
	}
	if setFlags["admin-sock"] {
		yc.AdminSock = adminSock
	}
	if setFlags["shadow-sock"] {
		yc.ShadowSock = shadowSock
	}
	if setFlags["expose-readyz-on-front"] {
		yc.ExposeReadyzOnFront = exposeReadyzOnFront
	}
	if setFlags["readyz-path"] {
		yc.ReadyzPath = readyzPath
	} else if yc.ReadyzPath == "" {
		yc.ReadyzPath = edge.DefaultReadyzPath
	}
	if setFlags["readyz-token"] {
		yc.ReadyzToken = readyzToken
	}
	if setFlags["index-mib"] {
		yc.IndexMiB = indexMiB
	}
	if setFlags["recipe-mib"] {
		yc.RecipeMiB = recipeMiB
	}
	if setFlags["inflight-mib"] {
		yc.InflightMiB = inflightMiB
	}
	if setFlags["webp-cache-mib"] {
		yc.WebPCacheMiB = webpCacheMiB
	}
	if setFlags["mem-limit-mib"] {
		yc.MemLimitMiB = memLimitMiB
	}
	if setFlags["skip-key-perm-check"] {
		yc.SkipKeyPermCheck = skipKeyPermCheck
	}

	if yc.FrontListen == "" && yc.TunnelListen == "" {
		return errors.New("at least one of -front-listen or -tunnel-listen (or config file) is required")
	}
	if yc.KeyFile == "" {
		return errors.New("-key-file (or key_file in config) is required")
	}

	frontNet, frontAddr, err := parseListenAddr(yc.FrontListen)
	if err != nil {
		return fmt.Errorf("front-listen: %w", err)
	}
	tunnelNet, tunnelAddr, err := parseListenAddr(yc.TunnelListen)
	if err != nil {
		return fmt.Errorf("tunnel-listen: %w", err)
	}

	if len(yc.TCPListeners) > 0 {
		seenTCP := make(map[string]struct{}, len(yc.TCPListeners))
		for i, tl := range yc.TCPListeners {
			if err := edgeproto.ValidateTCPRouteName(tl.Name); err != nil {
				return fmt.Errorf("tcp_listeners[%d]: %w", i, err)
			}
			if _, dup := seenTCP[tl.Name]; dup {
				return fmt.Errorf("tcp_listeners[%d]: duplicate name %q", i, tl.Name)
			}
			seenTCP[tl.Name] = struct{}{}
			netw, addr, err := parseListenAddr(tl.Listen)
			if err != nil {
				return fmt.Errorf("tcp_listeners[%d] (%s): %w", i, tl.Name, err)
			}
			if addr == "" || netw != "tcp" {
				return fmt.Errorf("tcp_listeners[%d] (%s): listen must be a TCP host:port address, got %q", i, tl.Name, tl.Listen)
			}
		}
	}

	keyOpts := &edgeproto.KeyFileOptions{SkipPermCheck: yc.SkipKeyPermCheck}
	keys, err := edgeproto.LoadKeyRing(yc.KeyFile, keyOpts)
	if err != nil {
		return fmt.Errorf("load key-file %q: %w", yc.KeyFile, err)
	}
	dialCfg, err := parseEdgeDialConfig(&yc, keyOpts)
	if err != nil {
		return err
	}
	dialKeys := dialCfg.DialKeys

	var drainTimeout time.Duration
	if yc.DrainTimeout != "" {
		drainTimeout, err = time.ParseDuration(yc.DrainTimeout)
		if err != nil {
			return fmt.Errorf("parse drain_timeout %q: %w", yc.DrainTimeout, err)
		}
	}
	nodeIdleTTL, err := parseNodeIdleTTL(yc.NodeIdleTTL)
	if err != nil {
		return err
	}
	var bodyReadTimeout time.Duration
	if yc.BodyReadTimeout != "" {
		bodyReadTimeout, err = time.ParseDuration(yc.BodyReadTimeout)
		if err != nil {
			return fmt.Errorf("parse body_read_timeout %q: %w", yc.BodyReadTimeout, err)
		}
	}
	var maxBodyReadDuration time.Duration
	if yc.MaxBodyReadDuration != "" {
		maxBodyReadDuration, err = time.ParseDuration(yc.MaxBodyReadDuration)
		if err != nil {
			return fmt.Errorf("parse max_body_read_duration %q: %w", yc.MaxBodyReadDuration, err)
		}
	}
	var edg2AckTimeout time.Duration
	if yc.EDG2AckTimeout != "" {
		edg2AckTimeout, err = time.ParseDuration(yc.EDG2AckTimeout)
		if err != nil {
			return fmt.Errorf("parse edg2_ack_timeout %q: %w", yc.EDG2AckTimeout, err)
		}
	}

	var webpCfg webpstage.Config
	if yc.WebPMode != "" && yc.WebPMode != webpstage.ModeOff {
		webpCfg.Mode = yc.WebPMode
		webpCfg.Quality = yc.WebPQuality
		if webpCfg.Quality <= 0 {
			webpCfg.Quality = webpstage.DefaultQuality
		}
		webpCfg.Workers = yc.WebPWorkers
		if webpCfg.Workers <= 0 {
			webpCfg.Workers = 2
		}
		if yc.WebPWait != "" {
			w, werr := time.ParseDuration(yc.WebPWait)
			if werr != nil {
				return fmt.Errorf("parse webp_wait %q: %w", yc.WebPWait, werr)
			}
			webpCfg.Wait = w
		} else {
			webpCfg.Wait = edgeproto.DefaultImagesWait
		}
		if yc.WebPCacheMiB > 0 {
			webpCfg.CacheBytes = int(yc.WebPCacheMiB << 20)
		}
	} else if yc.WebPCacheMiB > 0 {
		webpCfg.CacheBytes = int(yc.WebPCacheMiB << 20)
	}

	if yc.MemLimitMiB > 0 {
		edg2.SetMemoryLimit(yc.MemLimitMiB)
	}

	var onDedupBypass edgeproto.BypassPolicy
	if bp := strings.TrimSpace(yc.OnDedupBypass); bp != "" {
		switch edgeproto.BypassPolicy(bp) {
		case edgeproto.BypassReject503, edgeproto.BypassZstd, edgeproto.BypassPlain:
			onDedupBypass = edgeproto.BypassPolicy(bp)
		default:
			return fmt.Errorf("invalid on_dedup_bypass %q (want reject_503, zstd, or plain)", bp)
		}
	}
	var maxPlainBypassKiB int
	if yc.MaxPlainBypassKiB != nil {
		if *yc.MaxPlainBypassKiB < 0 {
			return fmt.Errorf("invalid max_plain_bypass_kib %d (must be >= 0)", *yc.MaxPlainBypassKiB)
		}
		maxPlainBypassKiB = *yc.MaxPlainBypassKiB
	}
	var maxZstdBypassMiB int
	if yc.MaxZstdBypassMiB != nil {
		if *yc.MaxZstdBypassMiB < 0 {
			return fmt.Errorf("invalid max_zstd_bypass_mib %d (must be >= 0)", *yc.MaxZstdBypassMiB)
		}
		maxZstdBypassMiB = *yc.MaxZstdBypassMiB
	}
	var retryAfterSeconds int
	if yc.RetryAfterSeconds != nil {
		if *yc.RetryAfterSeconds < 0 {
			return fmt.Errorf("invalid retry_after_seconds %d (must be >= 0)", *yc.RetryAfterSeconds)
		}
		retryAfterSeconds = *yc.RetryAfterSeconds
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg := edge.Config{
		FrontNetwork:        frontNet,
		FrontAddr:           frontAddr,
		TCPListeners:        yc.TCPListeners,
		TunnelNetwork:       tunnelNet,
		TunnelAddr:          tunnelAddr,
		TunnelPath:               yc.TunnelPath,
		DialPath:                 dialCfg.DialPath,
		DialKeys:                 dialCfg.DialKeys,
		DialAllowedRoutes:        dialCfg.DialAllowedRoutes,
		DialRateLimitBytesPerSec: dialCfg.DialRateLimitBytesPerSec,
		DialBurstBytes:           dialCfg.DialBurstBytes,
		DialQuotaBytes:           dialCfg.DialQuotaBytes,
		DialQuotaWindow:          dialCfg.DialQuotaWindow,
		DialMaxConns:             dialCfg.DialMaxConns,
		DialIdleTimeout:          dialCfg.DialIdleTimeout,
		DialCoalesceDelay:        dialCfg.DialCoalesceDelay,
		TunnelTLSCert:            yc.TunnelTLSCert,
		TunnelTLSKey:        yc.TunnelTLSKey,
		ShadowSocket:        yc.ShadowSock,
		AdminSocket:         yc.AdminSock,
		ExposeReadyzOnFront: yc.ExposeReadyzOnFront,
		ReadyzPath:          yc.ReadyzPath,
		ReadyzToken:         yc.ReadyzToken,
		Keys:                keys,
		IndexBytes:          yc.IndexMiB << 20,
		RecipeBytes:         yc.RecipeMiB << 20,
		InflightLimitBytes:  yc.InflightMiB << 20,
		WebPConfig:          webpCfg,
		DrainTimeout:        drainTimeout,
		NodeIdleTTL:         nodeIdleTTL,
		BodyReadTimeout:     bodyReadTimeout,
		MaxBodyReadDuration: maxBodyReadDuration,
		EDG2AckTimeout:      edg2AckTimeout,
		StrictDedup:         yc.StrictDedup,
		OnDedupBypass:       onDedupBypass,
		MaxPlainBypassKiB:   maxPlainBypassKiB,
		MaxZstdBypassMiB:    maxZstdBypassMiB,
		RetryAfterSeconds:   retryAfterSeconds,
		MemLimits: edg2.MemoryLimits{
			MemLimitMiB: yc.MemLimitMiB,
			OOMScoreAdj: yc.OOMScoreAdj,
		},
		Logger: logger,
	}

	eng := edge.New(cfg)
	if err := eng.Start(context.Background()); err != nil {
		return err
	}

	logger.Info("edgefabric edge started",
		"pid", os.Getpid(),
		"front", eng.FrontAddr(),
		"tunnel", eng.TunnelAddr(),
		"admin", eng.AdminAddr(),
		"shadow", eng.ShadowAddr(),
	)

	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGHUP, syscall.SIGUSR2, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	effectiveDrain := drainTimeout
	if effectiveDrain <= 0 {
		effectiveDrain = edge.DefaultDrainTimeout
	}

	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case sig := <-sigCh:
			switch sig {
			case syscall.SIGHUP:
				if err := keys.ReloadFile(yc.KeyFile, keyOpts); err != nil {
					logger.Error("edge keyring reload failed; keeping previous keys", "err", err)
				} else {
					logger.Info("edge keyring reloaded", "has_next", keys.HasNext())
				}
				if dialKeys != nil {
					if err := dialKeys.ReloadFile(yc.DialKeyFile, keyOpts); err != nil {
						logger.Error("edge dial keyring reload failed; keeping previous dial keys", "err", err)
					} else {
						logger.Info("edge dial keyring reloaded", "has_next", dialKeys.HasNext())
					}
				}

			case syscall.SIGUSR2:
				logger.Info("edge received SIGUSR2; starting L3a seamless upgrade", "pid", os.Getpid())
				upCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				childPID, err := eng.TriggerUpgrade(upCtx)
				cancel()
				if err != nil {
					logger.Error("edge L3a upgrade failed; continuing to serve", "err", err)
					continue
				}
				logger.Info("edge L3a child ready; draining old process", "old_pid", os.Getpid(), "new_pid", childPID)
				drainCtx, dCancel := context.WithTimeout(context.Background(), effectiveDrain)
				_ = eng.Drain(drainCtx)
				dCancel()
				logger.Info("edge old process drained and exiting", "pid", os.Getpid())
				return nil

			case syscall.SIGINT, syscall.SIGTERM:
				logger.Info("edge shutting down gracefully", "signal", sig.String())
				drainCtx, cancel := context.WithTimeout(context.Background(), effectiveDrain)
				err := eng.Drain(drainCtx)
				cancel()
				return err
			}

		case <-ticker.C:
			// Exit cleanly if an admin POST /upgrade triggered draining in the background.
			if eng.Stats().Draining {
				drainCtx, cancel := context.WithTimeout(context.Background(), effectiveDrain)
				_ = eng.Drain(drainCtx)
				cancel()
				logger.Info("edge drained after upgrade and exiting", "pid", os.Getpid())
				return nil
			}
		}
	}
}
