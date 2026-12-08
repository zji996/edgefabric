package hotreload

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// EnvInheritFDs maps named listeners to inherited file descriptors,
	// formatted as "front=3,tunnel=4".
	EnvInheritFDs = "EDGEFABRIC_INHERIT_FDS"
	// EnvLegacyInheritFDs is the legacy fallback for EnvInheritFDs.
	EnvLegacyInheritFDs = "EDGELINK_INHERIT_FDS"

	// EnvStateFD holds the inherited read-end file descriptor of the anonymous
	// state transfer pipe passed from parent to child during Upgrade.
	EnvStateFD = "EDGEFABRIC_STATE_FD"
	// EnvLegacyStateFD is the legacy fallback for EnvStateFD.
	EnvLegacyStateFD = "EDGELINK_STATE_FD"

	// EnvReadyFD holds the inherited write-end file descriptor of the readiness
	// confirmation pipe passed from parent to child during Upgrade.
	EnvReadyFD = "EDGEFABRIC_READY_FD"
	// EnvLegacyReadyFD is the legacy fallback for EnvReadyFD.
	EnvLegacyReadyFD = "EDGELINK_READY_FD"

	readySignalOK     = "READY"
	readySignalErrPfx = "ERR:"

	// Linux sun_path is 108 bytes including NUL; keep a safety margin.
	maxUnixSocketPathLen = 104
)

var (
	// ErrUpgradeInProgress is returned if Upgrade is called concurrently.
	ErrUpgradeInProgress = errors.New("hotreload: upgrade already in progress")
	// ErrManagerClosed is returned when operating on a closed Manager.
	ErrManagerClosed = errors.New("hotreload: manager is closed")

	tempSocketSeq atomic.Uint64
)

// ListenOption configures how Manager.Listen creates a new listener.
type ListenOption func(*listenConfig)

type listenConfig struct {
	unixPerm        os.FileMode
	replaceExisting bool
}

// WithUnixPerm sets the file permissions applied to newly created Unix domain sockets.
func WithUnixPerm(perm os.FileMode) ListenOption {
	return func(c *listenConfig) {
		c.unixPerm = perm
	}
}

// WithReplaceExisting allows replacing an existing socket path atomically
// without rejecting an active listener at that path.
func WithReplaceExisting(replace bool) ListenOption {
	return func(c *listenConfig) {
		c.replaceExisting = replace
	}
}

// UpgradeOption configures how Manager.Upgrade spawns the replacement process.
type UpgradeOption func(*upgradeConfig)

type upgradeConfig struct {
	binaryPath string
	args       []string
	argsSet    bool
	extraEnv   []string
	stdout     io.Writer
	stderr     io.Writer
}

// WithBinaryPath overrides the executable path launched during Upgrade.
// Defaults to os.Executable().
func WithBinaryPath(path string) UpgradeOption {
	return func(c *upgradeConfig) {
		c.binaryPath = path
	}
}

// WithArgs overrides the arguments passed to the child process during Upgrade.
// Defaults to os.Args[1:].
func WithArgs(args ...string) UpgradeOption {
	return func(c *upgradeConfig) {
		c.args = append([]string(nil), args...)
		c.argsSet = true
	}
}

// WithExtraEnv appends additional KEY=VALUE entries to the child process environment.
func WithExtraEnv(env ...string) UpgradeOption {
	return func(c *upgradeConfig) {
		c.extraEnv = append(c.extraEnv, env...)
	}
}

// WithStdout sets the child process stdout writer (defaults to os.Stdout).
func WithStdout(w io.Writer) UpgradeOption {
	return func(c *upgradeConfig) {
		c.stdout = w
	}
}

// WithStderr sets the child process stderr writer (defaults to os.Stderr).
func WithStderr(w io.Writer) UpgradeOption {
	return func(c *upgradeConfig) {
		c.stderr = w
	}
}

type fileBackedListener interface {
	net.Listener
	File() (*os.File, error)
}

// Manager coordinates named TCP and Unix domain socket listeners across
// graceful SIGUSR2 upgrades, ensuring every *net.UnixListener has
// SetUnlinkOnClose(false) enforced.
type Manager struct {
	mu           sync.Mutex
	inherited    map[string]int
	hadInherited bool
	listeners    map[string]fileBackedListener
	upgrading    bool
	closed       bool
}

// NewManager creates a Manager and parses any inherited listener FDs from
// EDGEFABRIC_INHERIT_FDS (falling back to EDGELINK_INHERIT_FDS).
func NewManager() (*Manager, error) {
	raw := lookupEnvFallback(EnvInheritFDs, EnvLegacyInheritFDs)
	inherited, err := parseInheritFDs(raw)
	if err != nil {
		return nil, err
	}
	return &Manager{
		inherited:    inherited,
		hadInherited: len(inherited) > 0,
		listeners:    make(map[string]fileBackedListener),
	}, nil
}

// HasInherited reports whether this process started with inherited listener FDs.
func (m *Manager) HasInherited() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hadInherited
}

// Listen returns a named listener for network ("unix", "tcp", "tcp4", "tcp6")
// and address. If an inherited FD exists for name, it is recovered via
// net.FileListener; otherwise a new listener is created. Every *net.UnixListener
// unconditionally has SetUnlinkOnClose(false) applied.
func (m *Manager) Listen(name, network, address string, opts ...ListenOption) (net.Listener, error) {
	if err := validateListenerName(name); err != nil {
		return nil, err
	}

	var cfg listenConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, ErrManagerClosed
	}
	if _, exists := m.listeners[name]; exists {
		m.mu.Unlock()
		return nil, fmt.Errorf("hotreload: listener %q already registered", name)
	}
	inheritedFD, hasInherited := m.inherited[name]
	if hasInherited {
		delete(m.inherited, name)
	}
	m.mu.Unlock()

	var ln fileBackedListener
	var err error
	if hasInherited {
		ln, err = recoverInheritedListener(name, network, inheritedFD)
		if err != nil {
			return nil, err
		}
	} else {
		ln, err = createListener(network, address, cfg)
		if err != nil {
			return nil, err
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		_ = ln.Close()
		return nil, ErrManagerClosed
	}
	if _, exists := m.listeners[name]; exists {
		_ = ln.Close()
		return nil, fmt.Errorf("hotreload: listener %q already registered", name)
	}
	m.listeners[name] = ln
	return ln, nil
}

// ListenUnix is a typed helper around Listen for Unix domain sockets.
func (m *Manager) ListenUnix(name, path string, perm os.FileMode) (*net.UnixListener, error) {
	ln, err := m.Listen(name, "unix", path, WithUnixPerm(perm))
	if err != nil {
		return nil, err
	}
	ul, ok := ln.(*net.UnixListener)
	if !ok {
		return nil, fmt.Errorf("hotreload: listener %q expected *net.UnixListener, got %T", name, ln)
	}
	return ul, nil
}

// ListenTCP is a typed helper around Listen for TCP listeners.
func (m *Manager) ListenTCP(name, address string) (*net.TCPListener, error) {
	ln, err := m.Listen(name, "tcp", address)
	if err != nil {
		return nil, err
	}
	tl, ok := ln.(*net.TCPListener)
	if !ok {
		return nil, fmt.Errorf("hotreload: listener %q expected *net.TCPListener, got %T", name, ln)
	}
	return tl, nil
}

// Listener returns a previously registered listener by name.
func (m *Manager) Listener(name string) (net.Listener, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ln, ok := m.listeners[name]
	return ln, ok
}

// Names returns the sorted names of all registered listeners.
func (m *Manager) Names() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	names := make([]string, 0, len(m.listeners))
	for name := range m.listeners {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// CloseUnusedInherited closes any inherited listener FDs that were never
// claimed via Listen.
func (m *Manager) CloseUnusedInherited() error {
	m.mu.Lock()
	unused := m.inherited
	m.inherited = make(map[string]int)
	m.mu.Unlock()

	var firstErr error
	for name, fd := range unused {
		f := os.NewFile(uintptr(fd), "unused-"+name)
		if f != nil {
			if err := f.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// Close closes all registered listeners and any unclaimed inherited FDs.
// Because every *net.UnixListener has SetUnlinkOnClose(false), closing
// listeners will never unlink socket files from the filesystem.
func (m *Manager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	listeners := m.listeners
	m.listeners = make(map[string]fileBackedListener)
	unused := m.inherited
	m.inherited = make(map[string]int)
	m.mu.Unlock()

	var firstErr error
	for _, ln := range listeners {
		if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) && firstErr == nil {
			firstErr = err
		}
	}
	for name, fd := range unused {
		f := os.NewFile(uintptr(fd), "unused-"+name)
		if f != nil {
			if err := f.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// Upgrade spawns a replacement process, passes all registered listener FDs via
// ExtraFiles and EDGEFABRIC_INHERIT_FDS, transfers state through an anonymous
// os.Pipe(), and waits for the child to confirm readiness over a second pipe.
//
// If the child fails, exits prematurely, or ctx expires before READY is
// received, the child is terminated and all parent listeners remain untouched.
func (m *Manager) Upgrade(ctx context.Context, writeState func(w io.Writer) error, opts ...UpgradeOption) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	var cfg upgradeConfig
	cfg.stdout = os.Stdout
	cfg.stderr = os.Stderr
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.binaryPath == "" {
		exe, err := os.Executable()
		if err != nil {
			return 0, fmt.Errorf("hotreload: resolve executable path: %w", err)
		}
		cfg.binaryPath = exe
	}
	if !cfg.argsSet {
		cfg.args = os.Args[1:]
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return 0, ErrManagerClosed
	}
	if m.upgrading {
		m.mu.Unlock()
		return 0, ErrUpgradeInProgress
	}
	m.upgrading = true

	names := make([]string, 0, len(m.listeners))
	for name := range m.listeners {
		names = append(names, name)
	}
	sort.Strings(names)
	snapshot := make([]fileBackedListener, len(names))
	for i, name := range names {
		snapshot[i] = m.listeners[name]
	}
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		m.upgrading = false
		m.mu.Unlock()
	}()

	extraFiles := make([]*os.File, 0, len(snapshot)+2)
	inheritSpecs := make([]string, 0, len(snapshot))
	closeExtraFiles := func() {
		for _, f := range extraFiles {
			if f != nil {
				_ = f.Close()
			}
		}
	}

	for i, ln := range snapshot {
		f, err := dupListenerFile(names[i], ln)
		if err != nil {
			closeExtraFiles()
			return 0, fmt.Errorf("hotreload: dup listener %q fd: %w", names[i], err)
		}
		childFD := 3 + len(extraFiles)
		extraFiles = append(extraFiles, f)
		inheritSpecs = append(inheritSpecs, fmt.Sprintf("%s=%d", names[i], childFD))
	}

	stateR, stateW, err := os.Pipe()
	if err != nil {
		closeExtraFiles()
		return 0, fmt.Errorf("hotreload: create state pipe: %w", err)
	}
	readyR, readyW, err := os.Pipe()
	if err != nil {
		_ = stateR.Close()
		_ = stateW.Close()
		closeExtraFiles()
		return 0, fmt.Errorf("hotreload: create ready pipe: %w", err)
	}

	stateChildFD := 3 + len(extraFiles)
	extraFiles = append(extraFiles, stateR)
	readyChildFD := 3 + len(extraFiles)
	extraFiles = append(extraFiles, readyW)

	closeStateW := sync.OnceFunc(func() { _ = stateW.Close() })
	closeReadyR := sync.OnceFunc(func() { _ = readyR.Close() })

	cmd := exec.Command(cfg.binaryPath, cfg.args...)
	cmd.ExtraFiles = extraFiles
	cmd.Stdout = cfg.stdout
	cmd.Stderr = cfg.stderr
	cmd.Env = buildChildEnv(os.Environ(), cfg.extraEnv, strings.Join(inheritSpecs, ","), stateChildFD, readyChildFD)

	if err := cmd.Start(); err != nil {
		closeExtraFiles()
		closeStateW()
		closeReadyR()
		return 0, fmt.Errorf("hotreload: start child process: %w", err)
	}

	// Child has inherited its own copies of extraFiles; close parent copies immediately.
	closeExtraFiles()

	writeErrCh := make(chan error, 1)
	go func() {
		var wErr error
		if writeState != nil {
			wErr = writeState(stateW)
		}
		closeStateW()
		writeErrCh <- wErr
	}()

	type readyResult struct {
		line string
		err  error
	}
	readyCh := make(chan readyResult, 1)
	go func() {
		br := bufio.NewReader(readyR)
		line, rErr := br.ReadString('\n')
		closeReadyR()
		readyCh <- readyResult{line: line, err: rErr}
	}()

	abortChild := func(reason error) (int, error) {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		closeStateW()
		closeReadyR()
		<-writeErrCh
		<-readyCh
		_ = cmd.Wait()
		return 0, reason
	}

	select {
	case <-ctx.Done():
		return abortChild(fmt.Errorf("hotreload: upgrade aborted: %w", ctx.Err()))

	case res := <-readyCh:
		trimmed := strings.TrimSpace(res.line)
		if res.err != nil && trimmed == "" {
			closeStateW()
			<-writeErrCh
			waitErr := cmd.Wait()
			if waitErr != nil {
				return 0, fmt.Errorf("hotreload: child exited before ready: %w", waitErr)
			}
			return 0, fmt.Errorf("hotreload: child closed ready pipe before signaling ready: %w", res.err)
		}
		if strings.HasPrefix(trimmed, readySignalErrPfx) {
			msg := strings.TrimPrefix(trimmed, readySignalErrPfx)
			closeStateW()
			<-writeErrCh
			_ = cmd.Wait()
			return 0, fmt.Errorf("hotreload: child reported error: %s", msg)
		}
		if trimmed != readySignalOK {
			return abortChild(fmt.Errorf("hotreload: unexpected child ready signal %q", trimmed))
		}

		// Child signaled READY; ensure state writer finished cleanly.
		var writeErr error
		select {
		case writeErr = <-writeErrCh:
		case <-ctx.Done():
			return abortChild(fmt.Errorf("hotreload: waiting for state pipe finish: %w", ctx.Err()))
		}
		if writeErr != nil {
			return abortChild(fmt.Errorf("hotreload: state pipe write failed: %w", writeErr))
		}

		pid := cmd.Process.Pid
		go func() {
			_ = cmd.Wait()
		}()

		return pid, nil
	}
}

// HasStateFD reports whether the current process received a state transfer pipe FD.
func HasStateFD() bool {
	return strings.TrimSpace(lookupEnvFallback(EnvStateFD, EnvLegacyStateFD)) != ""
}

// ReceiveState reads transferred state from the anonymous pipe indicated by
// EDGEFABRIC_STATE_FD (falling back to EDGELINK_STATE_FD). If no state FD is
// configured (normal cold start), it returns nil without invoking readState.
func ReceiveState(readState func(r io.Reader) error) error {
	raw := strings.TrimSpace(lookupEnvFallback(EnvStateFD, EnvLegacyStateFD))
	if raw == "" {
		return nil
	}
	fd, err := strconv.Atoi(raw)
	if err != nil || fd < 3 {
		return fmt.Errorf("hotreload: invalid %s=%q", EnvStateFD, raw)
	}
	f := os.NewFile(uintptr(fd), "hotreload-state")
	if f == nil {
		return fmt.Errorf("hotreload: invalid state fd %d", fd)
	}
	defer f.Close()

	if readState == nil {
		_, err = io.Copy(io.Discard, f)
		return err
	}
	return readState(f)
}

// NotifyReady sends the child readiness status back to the parent process via
// EDGEFABRIC_READY_FD (falling back to EDGELINK_READY_FD). Passing nil signals
// READY; passing a non-nil error signals ERR:<message>. On a cold start with no
// ready FD configured, it is a no-op returning nil.
func NotifyReady(readyErr error) error {
	raw := strings.TrimSpace(lookupEnvFallback(EnvReadyFD, EnvLegacyReadyFD))
	if raw == "" {
		return nil
	}
	fd, err := strconv.Atoi(raw)
	if err != nil || fd < 3 {
		return fmt.Errorf("hotreload: invalid %s=%q", EnvReadyFD, raw)
	}
	f := os.NewFile(uintptr(fd), "hotreload-ready")
	if f == nil {
		return fmt.Errorf("hotreload: invalid ready fd %d", fd)
	}
	defer f.Close()

	var msg string
	if readyErr == nil {
		msg = readySignalOK + "\n"
	} else {
		sanitized := strings.NewReplacer("\r", " ", "\n", " ").Replace(readyErr.Error())
		msg = readySignalErrPfx + sanitized + "\n"
	}
	_, err = io.WriteString(f, msg)
	return err
}

func lookupEnvFallback(primary, fallback string) string {
	if v, ok := os.LookupEnv(primary); ok && strings.TrimSpace(v) != "" {
		return v
	}
	if v, ok := os.LookupEnv(fallback); ok && strings.TrimSpace(v) != "" {
		return v
	}
	return ""
}

func parseInheritFDs(raw string) (map[string]int, error) {
	result := make(map[string]int)
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return result, nil
	}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, fdStr, ok := strings.Cut(part, "=")
		if !ok {
			return nil, fmt.Errorf("hotreload: malformed inherit fd entry %q", part)
		}
		name = strings.TrimSpace(name)
		if err := validateListenerName(name); err != nil {
			return nil, err
		}
		fd, err := strconv.Atoi(strings.TrimSpace(fdStr))
		if err != nil || fd < 3 {
			return nil, fmt.Errorf("hotreload: invalid fd %q for listener %q", fdStr, name)
		}
		if _, dup := result[name]; dup {
			return nil, fmt.Errorf("hotreload: duplicate inherited listener %q", name)
		}
		result[name] = fd
	}
	return result, nil
}

func validateListenerName(name string) error {
	if name == "" {
		return errors.New("hotreload: listener name must not be empty")
	}
	if strings.ContainsAny(name, "=, \t\r\n") {
		return fmt.Errorf("hotreload: invalid listener name %q", name)
	}
	return nil
}

func recoverInheritedListener(name, network string, fd int) (fileBackedListener, error) {
	f := os.NewFile(uintptr(fd), name)
	if f == nil {
		return nil, fmt.Errorf("hotreload: invalid inherited fd %d for %q", fd, name)
	}
	ln, err := net.FileListener(f)
	_ = f.Close()
	if err != nil {
		return nil, fmt.Errorf("hotreload: recover listener %q from fd %d: %w", name, fd, err)
	}

	switch typed := ln.(type) {
	case *net.UnixListener:
		// Hard guarantee: never unlink the socket file when this listener closes.
		typed.SetUnlinkOnClose(false)
		if network != "unix" {
			_ = typed.Close()
			return nil, fmt.Errorf("hotreload: inherited listener %q is unix, requested %q", name, network)
		}
		return typed, nil
	case *net.TCPListener:
		if network != "tcp" && network != "tcp4" && network != "tcp6" {
			_ = typed.Close()
			return nil, fmt.Errorf("hotreload: inherited listener %q is tcp, requested %q", name, network)
		}
		return typed, nil
	default:
		_ = ln.Close()
		return nil, fmt.Errorf("hotreload: unsupported inherited listener type %T for %q", ln, name)
	}
}

func createListener(network, address string, cfg listenConfig) (fileBackedListener, error) {
	switch network {
	case "unix":
		return listenUnixAtomic(address, cfg.unixPerm, cfg.replaceExisting)
	case "tcp", "tcp4", "tcp6":
		ln, err := net.Listen(network, address)
		if err != nil {
			return nil, err
		}
		tl, ok := ln.(*net.TCPListener)
		if !ok {
			_ = ln.Close()
			return nil, fmt.Errorf("hotreload: unexpected tcp listener type %T", ln)
		}
		return tl, nil
	default:
		return nil, fmt.Errorf("hotreload: unsupported listener network %q (supported: unix, tcp, tcp4, tcp6)", network)
	}
}

// listenUnixAtomic binds a Unix domain socket with SetUnlinkOnClose(false).
// It prefers binding a temporary sibling socket, applying permissions, and
// atomically renaming it into place to avoid permission races and downtime gaps.
func listenUnixAtomic(path string, perm os.FileMode, replaceExisting bool) (*net.UnixListener, error) {
	if path == "" {
		return nil, errors.New("hotreload: unix socket path must not be empty")
	}

	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("hotreload: %q exists and is not a unix socket", path)
		}
		if !replaceExisting {
			conn, dialErr := net.DialTimeout("unix", path, 200*time.Millisecond)
			if dialErr == nil {
				_ = conn.Close()
				return nil, fmt.Errorf("hotreload: unix socket %q is already active", path)
			}
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("hotreload: stat unix socket %q: %w", path, err)
	}

	dir := filepath.Dir(path)
	seq := tempSocketSeq.Add(1)
	tmpPath := fmt.Sprintf("%s.%d.%d.tmp", path, os.Getpid(), seq)
	if len(tmpPath) > maxUnixSocketPathLen {
		tmpPath = filepath.Join(dir, fmt.Sprintf(".hr%x.%x.s", os.Getpid(), seq))
	}

	if len(tmpPath) <= maxUnixSocketPathLen {
		_ = os.Remove(tmpPath)
		ln, err := net.Listen("unix", tmpPath)
		if err != nil {
			return nil, fmt.Errorf("hotreload: listen temp unix socket %q: %w", tmpPath, err)
		}
		ul := ln.(*net.UnixListener)
		ul.SetUnlinkOnClose(false)
		if perm != 0 {
			if err := os.Chmod(tmpPath, perm); err != nil {
				_ = ul.Close()
				_ = os.Remove(tmpPath)
				return nil, fmt.Errorf("hotreload: chmod unix socket %q: %w", tmpPath, err)
			}
		}
		if err := os.Rename(tmpPath, path); err != nil {
			_ = ul.Close()
			_ = os.Remove(tmpPath)
			return nil, fmt.Errorf("hotreload: atomic rename %q -> %q: %w", tmpPath, path, err)
		}
		return ul, nil
	}

	// Fallback when even the shortened temp path exceeds sun_path limit.
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("hotreload: remove stale unix socket %q: %w", path, err)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("hotreload: listen unix socket %q: %w", path, err)
	}
	ul := ln.(*net.UnixListener)
	ul.SetUnlinkOnClose(false)
	if perm != 0 {
		if err := os.Chmod(path, perm); err != nil {
			_ = ul.Close()
			_ = os.Remove(path)
			return nil, fmt.Errorf("hotreload: chmod unix socket %q: %w", path, err)
		}
	}
	return ul, nil
}

// buildChildEnv constructs the environment for the replacement process.
// It strips only per-generation FD-passing variables (EDGEFABRIC_*/EDGELINK_*)
// and intentionally preserves NOTIFY_SOCKET and all other inherited variables
// across arbitrary upgrade generations (Gen1 -> Gen2 -> Gen3) so every generation
// can report MAINPID= transitions to systemd.
func buildChildEnv(baseEnv, extraEnv []string, inheritSpec string, stateFD, readyFD int) []string {
	env := make([]string, 0, len(baseEnv)+len(extraEnv)+3)
	for _, kv := range baseEnv {
		if isHotReloadEnv(kv) {
			continue
		}
		env = append(env, kv)
	}
	for _, kv := range extraEnv {
		if isHotReloadEnv(kv) {
			continue
		}
		env = append(env, kv)
	}
	if inheritSpec != "" {
		env = append(env, EnvInheritFDs+"="+inheritSpec)
	}
	env = append(env,
		fmt.Sprintf("%s=%d", EnvStateFD, stateFD),
		fmt.Sprintf("%s=%d", EnvReadyFD, readyFD),
	)
	return env
}

// isHotReloadEnv reports whether kv is a per-generation FD-handoff variable
// that must be replaced by buildChildEnv. NOTIFY_SOCKET is explicitly excluded
// so it survives across generations.
func isHotReloadEnv(kv string) bool {
	k, _, ok := strings.Cut(kv, "=")
	if !ok {
		return false
	}
	switch k {
	case EnvInheritFDs, EnvLegacyInheritFDs, EnvStateFD, EnvLegacyStateFD, EnvReadyFD, EnvLegacyReadyFD:
		return true
	default:
		return false
	}
}
