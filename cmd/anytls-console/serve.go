package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/zji996/edgefabric/pkg/anytlsconsole"
	"github.com/zji996/edgefabric/pkg/anytlsconsole/web"
	"gopkg.in/yaml.v3"
)

const (
	defaultStateFile          = "/var/lib/anytls-console/state.json"
	defaultAdminFile          = "/var/lib/anytls-console/admin.json"
	defaultLegacyPasswordFile = "/etc/anytls/server.password"
	defaultFallbackAddr       = "127.0.0.1:80"
)

type serveConfig struct {
	Listen                string `yaml:"listen"`
	ConsoleListen         string `yaml:"console_listen"`
	ServerName            string `yaml:"server_name"`
	PublicHost            string `yaml:"public_host"`
	PublicPort            int    `yaml:"public_port"`
	Fallback              string `yaml:"fallback"`
	Cert                  string `yaml:"cert"`
	Key                   string `yaml:"key"`
	TLSCert               string `yaml:"tls_cert"`
	TLSKey                string `yaml:"tls_key"`
	DedupBackend          string `yaml:"dedup_backend"`
	DedupBuiltinStream    bool   `yaml:"dedup_builtin_stream"`
	StateFile             string `yaml:"state_file"`
	AdminFile             string `yaml:"admin_file"`
	LegacyPasswordFile    string `yaml:"legacy_password_file"`
	AllowLoopbackOutbound bool   `yaml:"allow_loopback_outbound"`
}

func defaultServeConfig() serveConfig {
	return serveConfig{
		Listen:             anytlsconsole.DefaultListenAddr,
		ConsoleListen:      anytlsconsole.DefaultConsoleAddr,
		Fallback:           defaultFallbackAddr,
		StateFile:          defaultStateFile,
		AdminFile:          defaultAdminFile,
		LegacyPasswordFile: defaultLegacyPasswordFile,
	}
}

type adminCredentialFile struct {
	Version      int       `json:"version"`
	PasswordHash string    `json:"password_hash"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// serveReadyInfo reports bound listener addresses to tests or callers once listening.
type serveReadyInfo struct {
	DataAddr    string
	ConsoleAddr string
	InitPwd     string
}

func runServe(ctx context.Context, args []string, stdout, stderr io.Writer, readyCh chan<- serveReadyInfo) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		configPath            string
		listenAddr            string
		consoleListen         string
		serverName            string
		fallbackAddr          string
		certFile              string
		keyFile               string
		tlsCertFile           string
		tlsKeyFile            string
		dedupBackend          string
		dedupBuiltinStream    bool
		stateFile             string
		adminFile             string
		legacyPasswordFile    string
		allowLoopbackOutbound bool
	)

	fs.StringVar(&configPath, "config", "", "optional YAML configuration file")
	fs.StringVar(&listenAddr, "listen", anytlsconsole.DefaultListenAddr, "AnyTLS data-plane listen address (default 0.0.0.0:9443)")
	fs.StringVar(&consoleListen, "console-listen", anytlsconsole.DefaultConsoleAddr, "Web console HTTP listen address (default 127.0.0.1:19443)")
	fs.StringVar(&serverName, "server-name", "", "public hostname/IP used for client export and SNI")
	fs.StringVar(&fallbackAddr, "fallback", defaultFallbackAddr, "fallback TCP address for non-AnyTLS traffic (empty disables)")
	fs.StringVar(&certFile, "cert", "", "optional TLS certificate PEM path (alias of -tls-cert)")
	fs.StringVar(&keyFile, "key", "", "optional TLS private key PEM path (alias of -tls-key)")
	fs.StringVar(&tlsCertFile, "tls-cert", "", "optional TLS certificate PEM path (hot-reloaded by mtime; self-signed if empty)")
	fs.StringVar(&tlsKeyFile, "tls-key", "", "optional TLS private key PEM path (hot-reloaded by mtime)")
	fs.StringVar(&dedupBackend, "dedup-backend", "", "optional dedup.anytls.arpa backend (e.g. builtin, unix:/run/anytls-dedup/back.sock, or 127.0.0.1:18443)")
	fs.BoolVar(&dedupBuiltinStream, "dedup-builtin-stream", false, "enable builtin native edg2_stream decoder alongside external dedup_backend")
	fs.StringVar(&stateFile, "state-file", defaultStateFile, "path to persistent keys & audit state JSON")
	fs.StringVar(&adminFile, "admin-file", defaultAdminFile, "path to admin password hash JSON (0600)")
	fs.StringVar(&legacyPasswordFile, "legacy-password-file", defaultLegacyPasswordFile, "path to legacy :8443 password file for one-click import")
	fs.BoolVar(&allowLoopbackOutbound, "allow-loopback-outbound", false, "allow outbound connections to loopback addresses (testing only)")

	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg := defaultServeConfig()
	if configPath != "" {
		raw, err := os.ReadFile(configPath)
		if err != nil {
			return fmt.Errorf("read config %s: %w", configPath, err)
		}
		if err := yaml.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf("parse config %s: %w", configPath, err)
		}
	}

	// Explicitly passed flags override YAML config values.
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "listen":
			cfg.Listen = listenAddr
		case "console-listen":
			cfg.ConsoleListen = consoleListen
		case "server-name":
			cfg.ServerName = serverName
		case "fallback":
			cfg.Fallback = fallbackAddr
		case "cert":
			cfg.Cert = certFile
		case "key":
			cfg.Key = keyFile
		case "tls-cert":
			cfg.TLSCert = tlsCertFile
		case "tls-key":
			cfg.TLSKey = tlsKeyFile
		case "dedup-backend":
			cfg.DedupBackend = dedupBackend
		case "dedup-builtin-stream":
			cfg.DedupBuiltinStream = dedupBuiltinStream
		case "state-file":
			cfg.StateFile = stateFile
		case "admin-file":
			cfg.AdminFile = adminFile
		case "legacy-password-file":
			cfg.LegacyPasswordFile = legacyPasswordFile
		case "allow-loopback-outbound":
			cfg.AllowLoopbackOutbound = allowLoopbackOutbound
		}
	})

	if cfg.Listen == "" {
		cfg.Listen = anytlsconsole.DefaultListenAddr
	}
	if cfg.ConsoleListen == "" {
		cfg.ConsoleListen = anytlsconsole.DefaultConsoleAddr
	}
	if cfg.StateFile == "" {
		cfg.StateFile = defaultStateFile
	}
	if cfg.AdminFile == "" {
		cfg.AdminFile = defaultAdminFile
	}
	if cfg.LegacyPasswordFile == "" {
		cfg.LegacyPasswordFile = defaultLegacyPasswordFile
	}

	adminHash, initPwd, err := ensureAdminCredentialFile(cfg.AdminFile)
	if err != nil {
		return fmt.Errorf("admin credentials: %w", err)
	}

	store, err := anytlsconsole.NewStore(anytlsconsole.StoreConfig{
		StatePath: cfg.StateFile,
	})
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer func() {
		_ = store.Close()
	}()

	// Keep store's admin hash synchronized with admin.json as the source of truth.
	if store.AdminPasswordHash() != adminHash {
		if err := store.SetAdminPasswordHash(adminHash, "system", false); err != nil {
			return fmt.Errorf("sync admin hash to store: %w", err)
		}
	}

	auth, err := anytlsconsole.NewAdminAuth(store, anytlsconsole.AdminAuthConfig{
		InitialPasswordHash: adminHash,
		AdminFile:           cfg.AdminFile,
	})
	if err != nil {
		return fmt.Errorf("init admin auth: %w", err)
	}

	effectiveCert := cfg.TLSCert
	if effectiveCert == "" {
		effectiveCert = cfg.Cert
	}
	effectiveKey := cfg.TLSKey
	if effectiveKey == "" {
		effectiveKey = cfg.Key
	}

	srv, err := anytlsconsole.NewServer(store, anytlsconsole.ServerConfig{
		ListenAddr:            cfg.Listen,
		FallbackAddr:          cfg.Fallback,
		CertFile:              effectiveCert,
		KeyFile:               effectiveKey,
		DedupBackend:          cfg.DedupBackend,
		DedupBuiltinStream:    cfg.DedupBuiltinStream,
		AllowLoopbackOutbound: cfg.AllowLoopbackOutbound,
	})
	if err != nil {
		return fmt.Errorf("init anytls server: %w", err)
	}

	dataLn, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen anytls data plane %s: %w", cfg.Listen, err)
	}
	consoleLn, err := net.Listen("tcp", cfg.ConsoleListen)
	if err != nil {
		_ = dataLn.Close()
		return fmt.Errorf("listen console http %s: %w", cfg.ConsoleListen, err)
	}

	publicHost := cfg.PublicHost
	if publicHost == "" {
		publicHost = cfg.ServerName
	}
	publicPort := cfg.PublicPort
	if publicPort == 0 {
		if _, pStr, err := net.SplitHostPort(dataLn.Addr().String()); err == nil {
			if p, err := strconv.Atoi(pStr); err == nil {
				publicPort = p
			}
		}
	}

	api := anytlsconsole.NewAPI(store, auth, srv, anytlsconsole.APIConfig{
		Version:            version,
		ConsoleAddr:        consoleLn.Addr().String(),
		PublicHost:         publicHost,
		PublicPort:         publicPort,
		ServerName:         cfg.ServerName,
		LegacyPasswordFile: cfg.LegacyPasswordFile,
	})

	httpSrv := &http.Server{
		Handler:           api.Handler(web.FS()),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	dataErrCh := make(chan error, 1)
	go func() {
		dataErrCh <- srv.Serve(dataLn)
	}()

	httpErrCh := make(chan error, 1)
	go func() {
		err := httpSrv.Serve(consoleLn)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		httpErrCh <- err
	}()

	consoleURL := "http://" + consoleLn.Addr().String()
	fmt.Fprintf(stdout, "anytls-console %s started\n", version)
	fmt.Fprintf(stdout, "  AnyTLS data plane : %s\n", dataLn.Addr().String())
	fmt.Fprintf(stdout, "  Web console       : %s\n", consoleURL)
	fmt.Fprintf(stdout, "  State file        : %s\n", cfg.StateFile)
	fmt.Fprintf(stdout, "  Admin file        : %s\n", cfg.AdminFile)

	if initPwd != "" {
		_, cPort, _ := net.SplitHostPort(consoleLn.Addr().String())
		if cPort == "" {
			cPort = "19443"
		}
		fmt.Fprintf(stdout, "\n============================================================\n")
		fmt.Fprintf(stdout, "  INITIAL ADMIN PASSWORD (shown once, save it now):\n")
		fmt.Fprintf(stdout, "  %s\n\n", initPwd)
		fmt.Fprintf(stdout, "  Console URL       : %s\n", consoleURL)
		fmt.Fprintf(stdout, "  SSH Tunnel        : ssh -N -L %s:127.0.0.1:%s root@<your-server>\n", cPort, cPort)
		fmt.Fprintf(stdout, "============================================================\n\n")
	}

	if readyCh != nil {
		readyCh <- serveReadyInfo{
			DataAddr:    dataLn.Addr().String(),
			ConsoleAddr: consoleLn.Addr().String(),
			InitPwd:     initPwd,
		}
	}

	var runErr error
	select {
	case <-ctx.Done():
	case err := <-dataErrCh:
		if err != nil {
			runErr = fmt.Errorf("data plane exited: %w", err)
		}
	case err := <-httpErrCh:
		if err != nil {
			runErr = fmt.Errorf("console http exited: %w", err)
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	_ = srv.Close()
	_ = store.Flush()
	return runErr
}

func runResetAdmin(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("reset-admin", flag.ContinueOnError)
	var (
		adminFile string
		password  string
	)
	fs.StringVar(&adminFile, "admin-file", defaultAdminFile, "path to admin password hash JSON")
	fs.StringVar(&password, "password", "", "new admin password (auto-generated if empty)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	generated := false
	if password == "" {
		var err error
		password, err = generateRandomPassword(24)
		if err != nil {
			return fmt.Errorf("generate password: %w", err)
		}
		generated = true
	}

	hash, err := anytlsconsole.HashPassword(password)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}
	if err := writeAdminCredentialFile(adminFile, hash); err != nil {
		return err
	}

	fmt.Fprintf(stdout, "admin password updated in %s\n", adminFile)
	if generated {
		fmt.Fprintf(stdout, "new admin password: %s\n", password)
	}
	return nil
}

func runImportLegacy(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("import-legacy", flag.ContinueOnError)
	var (
		stateFile          string
		legacyPasswordFile string
		name               string
	)
	fs.StringVar(&stateFile, "state-file", defaultStateFile, "path to persistent state JSON")
	fs.StringVar(&legacyPasswordFile, "legacy-password-file", defaultLegacyPasswordFile, "path to legacy :8443 password file")
	fs.StringVar(&name, "name", "legacy-default", "name assigned to the imported key")
	if err := fs.Parse(args); err != nil {
		return err
	}

	store, err := anytlsconsole.NewStore(anytlsconsole.StoreConfig{
		StatePath: stateFile,
	})
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer func() {
		_ = store.Close()
	}()

	rec, imported, err := store.ImportLegacyPasswordFile(legacyPasswordFile, name, "cli")
	if err != nil {
		return err
	}
	if imported {
		fmt.Fprintf(stdout, "imported legacy key %q (id=%s) from %s\n", rec.Name, rec.ID, legacyPasswordFile)
	} else {
		fmt.Fprintf(stdout, "legacy key already exists as %q (id=%s), skipped\n", rec.Name, rec.ID)
	}
	return nil
}

func ensureAdminCredentialFile(path string) (hash string, initialPlain string, err error) {
	raw, readErr := os.ReadFile(path)
	if readErr == nil {
		var cred adminCredentialFile
		if err := json.Unmarshal(raw, &cred); err != nil {
			return "", "", fmt.Errorf("parse %s: %w", path, err)
		}
		if strings.TrimSpace(cred.PasswordHash) == "" {
			return "", "", fmt.Errorf("%s has empty password_hash", path)
		}
		return cred.PasswordHash, "", nil
	}
	if !errors.Is(readErr, os.ErrNotExist) {
		return "", "", fmt.Errorf("read %s: %w", path, readErr)
	}

	plain, err := generateRandomPassword(24)
	if err != nil {
		return "", "", fmt.Errorf("generate initial admin password: %w", err)
	}
	hash, err = anytlsconsole.HashPassword(plain)
	if err != nil {
		return "", "", fmt.Errorf("hash initial admin password: %w", err)
	}
	if err := writeAdminCredentialFile(path, hash); err != nil {
		return "", "", err
	}
	return hash, plain, nil
}

func writeAdminCredentialFile(path, hash string) error {
	return anytlsconsole.WriteAdminCredentialFile(path, hash)
}

func generateRandomPassword(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
