package main

import (
	"context"
	"crypto/tls"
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
	"github.com/zji996/edgefabric/internal/edgeproto"
	"github.com/zji996/edgefabric/internal/lan"
	"gopkg.in/yaml.v3"
)

type lanEgressYAML struct {
	Name               string   `yaml:"name"`
	TunnelURL          string   `yaml:"tunnel_url"`
	TunnelUnix         string   `yaml:"tunnel_unix"`
	TunnelUnixSocket   string   `yaml:"tunnel_unix_socket"`
	KeyFile            string   `yaml:"key_file"`
	Carriers           int      `yaml:"carriers"`
	CarrierCount       int      `yaml:"carrier_count"`
	Hosts              []string `yaml:"hosts"`
	Tags               []string `yaml:"tags"`
	InsecureSkipVerify bool     `yaml:"insecure_skip_verify"`
}

type lanYAMLConfig struct {
	NodeID             string          `yaml:"node_id"`
	Routes             string          `yaml:"routes"`
	TunnelURL          string          `yaml:"tunnel_url"`
	TunnelUnix         string          `yaml:"tunnel_unix"`
	KeyFile            string          `yaml:"key_file"`
	Carriers           int             `yaml:"carriers"`
	CacheMiB           int64           `yaml:"cache_mib"`
	RecipeMiB          int64           `yaml:"recipe_mib"`
	InflightMiB        int64           `yaml:"inflight_mib"`
	MemLimitMiB        int64           `yaml:"mem_limit_mib"`
	OOMScoreAdj        int             `yaml:"oom_score_adj"`
	AdminSock          string          `yaml:"admin_sock"`
	HandoffSock        string          `yaml:"handoff_sock"`
	ShadowSSEDuration  string          `yaml:"shadow_sse_duration"`
	DrainTimeout       string          `yaml:"drain_timeout"`
	InsecureSkipVerify bool            `yaml:"insecure_skip_verify"`
	SkipKeyPermCheck   bool            `yaml:"skip_key_perm_check"`
	Egresses           []lanEgressYAML `yaml:"egresses"`
}

func buildLanEgresses(raw []lanEgressYAML, defaultKeys *edgeproto.KeyRing, defaultCarriers int, insecureTLS *tls.Config, defaultInsecure bool, keyOpts *edgeproto.KeyFileOptions) ([]lan.EgressConfig, error) {
	out := make([]lan.EgressConfig, 0, len(raw))
	for i, item := range raw {
		unixSock := strings.TrimSpace(item.TunnelUnix)
		if unixSock == "" {
			unixSock = strings.TrimSpace(item.TunnelUnixSocket)
		}
		carriers := item.Carriers
		if carriers <= 0 {
			carriers = item.CarrierCount
		}
		if carriers <= 0 {
			carriers = defaultCarriers
		}

		var kr *edgeproto.KeyRing
		if strings.TrimSpace(item.KeyFile) != "" {
			var err error
			kr, err = edgeproto.LoadKeyRing(strings.TrimSpace(item.KeyFile), keyOpts)
			if err != nil {
				return nil, fmt.Errorf("egress[%d] (%s) load key_file %q: %w", i, item.Name, item.KeyFile, err)
			}
		} else {
			kr = defaultKeys
		}

		var tlsCfg *tls.Config
		if item.InsecureSkipVerify || defaultInsecure {
			tlsCfg = insecureTLS
		}

		out = append(out, lan.EgressConfig{
			Name:             item.Name,
			TunnelURL:        item.TunnelURL,
			TunnelUnixSocket: unixSock,
			KeyFile:          item.KeyFile,
			KeyRing:          kr,
			CarrierCount:     carriers,
			Hosts:            item.Hosts,
			Tags:             item.Tags,
			TLSConfig:        tlsCfg,
		})
	}
	return out, nil
}

func runLan(args []string) error {
	fs := flag.NewFlagSet("lan", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		configPath         string
		nodeID             string
		routesPath         string
		tunnelURL          string
		tunnelUnix         string
		keyFile            string
		carriers           int
		cacheMiB           int64
		recipeMiB          int64
		inflightMiB        int64
		memLimitMiB        int64
		adminSock          string
		handoffSock        string
		handoffFrom        string
		shadowSSEDuration  time.Duration
		insecureSkipVerify bool
		skipKeyPermCheck   bool
	)

	fs.StringVar(&configPath, "config", "", "path to lan.yaml config file")
	fs.StringVar(&nodeID, "node-id", "", "unique LAN node identifier")
	fs.StringVar(&routesPath, "routes", "", "path to routes.yaml")
	fs.StringVar(&tunnelURL, "tunnel-url", "", "Edge carrier endpoint URL (https:// or http://)")
	fs.StringVar(&tunnelUnix, "tunnel-unix", "", "optional Unix socket path for H2C carrier dial")
	fs.StringVar(&keyFile, "key-file", "", "path to HMAC keyring file (mode 0600)")
	fs.IntVar(&carriers, "carriers", lan.DefaultCarrierCount, "number of concurrent H2 carriers per egress (1..8)")
	fs.Int64Var(&cacheMiB, "cache-mib", 0, "EDG2 decoder chunk cache capacity in MiB")
	fs.Int64Var(&recipeMiB, "recipe-mib", 0, "EDG2 decoder recipe cache capacity in MiB")
	fs.Int64Var(&inflightMiB, "inflight-mib", 0, "EDG2 in-flight decode memory budget in MiB")
	fs.Int64Var(&memLimitMiB, "mem-limit-mib", 0, "Go soft memory limit (GOMEMLIMIT) in MiB")
	fs.StringVar(&adminSock, "admin-sock", "", "path to local admin UDS (/healthz, /stats, /reload, /drain)")
	fs.StringVar(&handoffSock, "handoff-sock", "", "path to L3b SO_PEERCRED handoff UDS listener")
	fs.StringVar(&handoffFrom, "handoff-from", "", "path to existing LAN handoff UDS for L3b hot cache takeover")
	fs.DurationVar(&shadowSSEDuration, "shadow-sse-duration", 0, "synthetic SSE duration for Shadow Sink")
	fs.BoolVar(&insecureSkipVerify, "insecure-skip-verify", false, "skip TLS certificate verification (local tests only)")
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

	var yc lanYAMLConfig
	if configPath != "" {
		raw, err := os.ReadFile(configPath)
		if err != nil {
			return fmt.Errorf("read config %q: %w", configPath, err)
		}
		if err := yaml.Unmarshal(raw, &yc); err != nil {
			return fmt.Errorf("parse config %q: %w", configPath, err)
		}
	}

	if setFlags["node-id"] {
		yc.NodeID = nodeID
	}
	if setFlags["routes"] {
		yc.Routes = routesPath
	}
	if setFlags["tunnel-url"] {
		yc.TunnelURL = tunnelURL
	}
	if setFlags["tunnel-unix"] {
		yc.TunnelUnix = tunnelUnix
	}
	if setFlags["key-file"] {
		yc.KeyFile = keyFile
	}
	if setFlags["carriers"] {
		yc.Carriers = carriers
	} else if yc.Carriers == 0 {
		yc.Carriers = lan.DefaultCarrierCount
	}
	if setFlags["cache-mib"] {
		yc.CacheMiB = cacheMiB
	}
	if setFlags["recipe-mib"] {
		yc.RecipeMiB = recipeMiB
	}
	if setFlags["inflight-mib"] {
		yc.InflightMiB = inflightMiB
	}
	if setFlags["mem-limit-mib"] {
		yc.MemLimitMiB = memLimitMiB
	}
	if setFlags["admin-sock"] {
		yc.AdminSock = adminSock
	}
	if setFlags["handoff-sock"] {
		yc.HandoffSock = handoffSock
	}
	if setFlags["insecure-skip-verify"] {
		yc.InsecureSkipVerify = insecureSkipVerify
	}
	if setFlags["skip-key-perm-check"] {
		yc.SkipKeyPermCheck = skipKeyPermCheck
	}

	if yc.NodeID == "" {
		return errors.New("-node-id (or node_id in config) is required")
	}

	keyOpts := &edgeproto.KeyFileOptions{SkipPermCheck: yc.SkipKeyPermCheck}
	var defaultKeys *edgeproto.KeyRing
	if strings.TrimSpace(yc.KeyFile) != "" {
		var err error
		defaultKeys, err = edgeproto.LoadKeyRing(strings.TrimSpace(yc.KeyFile), keyOpts)
		if err != nil {
			return fmt.Errorf("load key-file %q: %w", yc.KeyFile, err)
		}
	}

	insecureTLS := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, //nolint:gosec // explicitly requested for local self-signed tests
	}
	var defaultTLS *tls.Config
	if yc.InsecureSkipVerify {
		defaultTLS = insecureTLS
	}

	var egresses []lan.EgressConfig
	if len(yc.Egresses) > 0 {
		var err error
		egresses, err = buildLanEgresses(yc.Egresses, defaultKeys, yc.Carriers, insecureTLS, yc.InsecureSkipVerify, keyOpts)
		if err != nil {
			return err
		}
	} else if yc.TunnelURL == "" {
		return errors.New("either -tunnel-url or egresses in config is required")
	}

	var sseDur time.Duration
	if setFlags["shadow-sse-duration"] {
		sseDur = shadowSSEDuration
	} else if yc.ShadowSSEDuration != "" {
		var err error
		sseDur, err = time.ParseDuration(yc.ShadowSSEDuration)
		if err != nil {
			return fmt.Errorf("parse shadow_sse_duration %q: %w", yc.ShadowSSEDuration, err)
		}
	}

	var drainTimeout time.Duration
	if yc.DrainTimeout != "" {
		var err error
		drainTimeout, err = time.ParseDuration(yc.DrainTimeout)
		if err != nil {
			return fmt.Errorf("parse drain_timeout %q: %w", yc.DrainTimeout, err)
		}
	}

	if yc.MemLimitMiB > 0 {
		edg2.SetMemoryLimit(yc.MemLimitMiB)
	}
	if yc.OOMScoreAdj > 0 {
		_ = edg2.PreferOOMKill(yc.OOMScoreAdj)
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg := lan.Config{
		NodeID:              yc.NodeID,
		Egresses:            egresses,
		TunnelURL:           yc.TunnelURL,
		TunnelUnixSocket:    yc.TunnelUnix,
		TLSConfig:           defaultTLS,
		KeyRing:             defaultKeys,
		CarrierCount:        yc.Carriers,
		RoutesPath:          yc.Routes,
		CacheBytes:          yc.CacheMiB << 20,
		RecipeBytes:         yc.RecipeMiB << 20,
		InflightBudgetBytes: yc.InflightMiB << 20,
		HandoffSocketPath:   yc.HandoffSock,
		AdminSocketPath:     yc.AdminSock,
		ShadowSSEDuration:   sseDur,
		DrainTimeout:        drainTimeout,
		Logger:              logger,
	}

	eng, err := lan.New(cfg)
	if err != nil {
		return err
	}

	ctx := context.Background()
	if handoffFrom != "" {
		// Pass long-lived ctx: StartWithHandoff derives the engine's lifetime context from it.
		if err := eng.StartWithHandoff(ctx, handoffFrom); err != nil {
			return fmt.Errorf("L3b handoff from %q failed: %w", handoffFrom, err)
		}
		ep, gen := eng.Identity()
		logger.Info("edgefabric lan started via L3b handoff",
			"pid", os.Getpid(),
			"node_id", yc.NodeID,
			"base_epoch", ep,
			"instance_gen", gen,
		)
	} else {
		if err := eng.Start(ctx); err != nil {
			return err
		}
		ep, gen := eng.Identity()
		logger.Info("edgefabric lan started",
			"pid", os.Getpid(),
			"node_id", yc.NodeID,
			"base_epoch", ep,
			"instance_gen", gen,
			"egresses", len(egresses),
		)
	}

	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	effectiveDrain := drainTimeout
	if effectiveDrain <= 0 {
		effectiveDrain = lan.DefaultDrainTimeout
	}

	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	var drainObservedAt time.Time

	for {
		select {
		case sig := <-sigCh:
			switch sig {
			case syscall.SIGHUP:
				if defaultKeys != nil && strings.TrimSpace(yc.KeyFile) != "" {
					if err := defaultKeys.ReloadFile(strings.TrimSpace(yc.KeyFile), keyOpts); err != nil {
						logger.Error("lan keyring reload failed; keeping previous keys", "err", err)
					}
				}
				if yc.Routes != "" {
					if gen, err := eng.ReloadRoutes(); err != nil {
						logger.Error("lan routes reload failed; keeping previous routes", "err", err)
					} else {
						logger.Info("lan routes reloaded", "route_gen", gen)
					}
				}
				if configPath != "" {
					raw, err := os.ReadFile(configPath)
					if err != nil {
						logger.Error("lan config reread failed on SIGHUP", "err", err)
						continue
					}
					var reloaded lanYAMLConfig
					if err := yaml.Unmarshal(raw, &reloaded); err != nil {
						logger.Error("lan config parse failed on SIGHUP; keeping previous egresses", "err", err)
						continue
					}
					reloadCarriers := reloaded.Carriers
					if reloadCarriers <= 0 {
						reloadCarriers = yc.Carriers
					}
					reloadKeys := defaultKeys
					if kf := strings.TrimSpace(reloaded.KeyFile); kf != "" {
						if kf == strings.TrimSpace(yc.KeyFile) && defaultKeys != nil {
							reloadKeys = defaultKeys
						} else if kr, kerr := edgeproto.LoadKeyRing(kf, keyOpts); kerr != nil {
							logger.Error("lan config key_file reload failed on SIGHUP; keeping previous keys", "err", kerr)
						} else {
							reloadKeys = kr
						}
					}
					reloadInsecure := reloaded.InsecureSkipVerify || yc.InsecureSkipVerify

					var newEgresses []lan.EgressConfig
					if len(reloaded.Egresses) > 0 {
						newEgresses, err = buildLanEgresses(reloaded.Egresses, reloadKeys, reloadCarriers, insecureTLS, reloadInsecure, keyOpts)
						if err != nil {
							logger.Error("lan egress config invalid on SIGHUP; keeping previous egresses", "err", err)
							continue
						}
					} else if strings.TrimSpace(reloaded.TunnelURL) != "" {
						var singleTLS *tls.Config
						if reloadInsecure {
							singleTLS = insecureTLS
						}
						newEgresses = []lan.EgressConfig{
							{
								Name:             "default",
								TunnelURL:        strings.TrimSpace(reloaded.TunnelURL),
								TunnelUnixSocket: strings.TrimSpace(reloaded.TunnelUnix),
								KeyFile:          strings.TrimSpace(reloaded.KeyFile),
								KeyRing:          reloadKeys,
								CarrierCount:     reloadCarriers,
								TLSConfig:        singleTLS,
							},
						}
					}

					if len(newEgresses) > 0 {
						if err := eng.ReloadEgresses(newEgresses); err != nil {
							logger.Error("lan egress reload failed; keeping previous egresses", "err", err)
						} else {
							logger.Info("lan egresses reloaded", "count", len(newEgresses))
						}
					}
				}

			case syscall.SIGINT, syscall.SIGTERM:
				logger.Info("lan shutting down gracefully", "signal", sig.String())
				drainCtx, cancel := context.WithTimeout(context.Background(), effectiveDrain)
				_ = eng.EnterDrain(drainCtx)
				cancel()
				return eng.Close()
			}

		case <-ticker.C:
			st := eng.Stats()
			if !st.Draining {
				continue
			}
			if drainObservedAt.IsZero() {
				drainObservedAt = time.Now()
				logger.Info("lan entered drain (handoff or admin); waiting for active streams to finish",
					"pid", os.Getpid(),
					"active_carriers", st.ActiveCarriers,
					"draining_carriers", st.DrainingCarriers,
					"active_streams", st.ActiveStreams,
				)
			}
			if (st.ActiveCarriers == 0 && st.DrainingCarriers == 0 && st.ActiveStreams == 0) ||
				time.Since(drainObservedAt) >= effectiveDrain {
				logger.Info("lan drain complete; exiting", "pid", os.Getpid())
				return eng.Close()
			}
		}
	}
}
