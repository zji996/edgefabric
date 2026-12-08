package hotreload

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	helperEnvMode  = "HOTRELOAD_TEST_HELPER_MODE"
	helperEnvFront = "HOTRELOAD_TEST_HELPER_FRONT"
)

// TestHotReloadHelperProcess is invoked as a subprocess by upgrade tests via
// self-exec (os.Executable). During normal `go test` runs without
// HOTRELOAD_TEST_HELPER_MODE set, it returns immediately.
func TestHotReloadHelperProcess(t *testing.T) {
	mode := os.Getenv(helperEnvMode)
	if mode == "" {
		return
	}

	switch mode {
	case "ok":
		runHelperOK()
	case "fail_ready":
		_ = NotifyReady(errors.New("simulated init failure"))
		os.Exit(1)
	case "crash":
		os.Exit(2)
	case "hang":
		time.Sleep(30 * time.Second)
		os.Exit(3)
	default:
		_ = NotifyReady(fmt.Errorf("unknown helper mode %q", mode))
		os.Exit(1)
	}
}

func runHelperOK() {
	mgr, err := NewManager()
	if err != nil {
		_ = NotifyReady(fmt.Errorf("NewManager: %w", err))
		os.Exit(1)
	}
	if !mgr.HasInherited() {
		_ = NotifyReady(errors.New("expected inherited listeners"))
		os.Exit(1)
	}
	if !HasStateFD() {
		_ = NotifyReady(errors.New("expected state pipe fd"))
		os.Exit(1)
	}

	var (
		stateLen  int64
		stateHash string
	)
	if err := ReceiveState(func(r io.Reader) error {
		h := sha256.New()
		n, copyErr := io.Copy(h, r)
		if copyErr != nil {
			return copyErr
		}
		stateLen = n
		stateHash = hex.EncodeToString(h.Sum(nil))
		return nil
	}); err != nil {
		_ = NotifyReady(fmt.Errorf("ReceiveState: %w", err))
		os.Exit(1)
	}

	frontPath := os.Getenv(helperEnvFront)
	frontLn, err := mgr.ListenUnix("front", frontPath, 0o660)
	if err != nil {
		_ = NotifyReady(fmt.Errorf("ListenUnix front: %w", err))
		os.Exit(1)
	}
	tunnelLn, err := mgr.ListenTCP("tunnel", "127.0.0.1:0")
	if err != nil {
		_ = NotifyReady(fmt.Errorf("ListenTCP tunnel: %w", err))
		os.Exit(1)
	}

	quitCh := make(chan struct{})
	var quitOnce sync.Once
	triggerQuit := func() {
		quitOnce.Do(func() { close(quitCh) })
	}

	serve := func(ln net.Listener) {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					line := sc.Text()
					if line == "QUIT" {
						_, _ = fmt.Fprintln(c, "BYE")
						triggerQuit()
						return
					}
					_, _ = fmt.Fprintf(c, "CHILD:%d:%d:%s:%s\n", os.Getpid(), stateLen, stateHash, line)
				}
			}(conn)
		}
	}

	go serve(frontLn)
	go serve(tunnelLn)

	if err := NotifyReady(nil); err != nil {
		os.Exit(1)
	}

	select {
	case <-quitCh:
	case <-time.After(30 * time.Second):
	}
	_ = mgr.Close()
	os.Exit(0)
}

func TestUpgradeUnixAndTCPInheritance(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("UDS FD inheritance test runs on linux")
	}

	dir := t.TempDir()
	frontPath := filepath.Join(dir, "front.sock")

	mgr, err := NewManager()
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	frontLn, err := mgr.ListenUnix("front", frontPath, 0o660)
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	tunnelLn, err := mgr.ListenTCP("tunnel", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenTCP: %v", err)
	}
	tunnelAddr := tunnelLn.Addr().String()

	origID, err := statFileIdentity(frontPath)
	if err != nil {
		t.Fatalf("statFileIdentity before upgrade: %v", err)
	}

	var parentConnsWG sync.WaitGroup
	startEchoServer := func(ln net.Listener) {
		go func() {
			for {
				conn, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				parentConnsWG.Add(1)
				go func(c net.Conn) {
					defer parentConnsWG.Done()
					defer c.Close()
					sc := bufio.NewScanner(c)
					for sc.Scan() {
						_, _ = fmt.Fprintf(c, "PARENT:%d:%s\n", os.Getpid(), sc.Text())
					}
				}(conn)
			}
		}()
	}
	startEchoServer(frontLn)
	startEchoServer(tunnelLn)

	// Connection A connects to parent before upgrade and stays open across upgrade.
	connA, err := net.DialTimeout("unix", frontPath, 2*time.Second)
	if err != nil {
		t.Fatalf("dial connA: %v", err)
	}
	defer connA.Close()
	readerA := bufio.NewReader(connA)

	if _, err := fmt.Fprintln(connA, "before-upgrade"); err != nil {
		t.Fatalf("write connA before upgrade: %v", err)
	}
	respA1, err := readerA.ReadString('\n')
	if err != nil {
		t.Fatalf("read connA before upgrade: %v", err)
	}
	wantA1 := fmt.Sprintf("PARENT:%d:before-upgrade\n", os.Getpid())
	if respA1 != wantA1 {
		t.Fatalf("connA before upgrade got %q, want %q", respA1, wantA1)
	}

	// Prepare 1 MiB state payload to transfer over the anonymous os.Pipe().
	const stateSize = 1 << 20
	statePayload := make([]byte, stateSize)
	for i := range statePayload {
		statePayload[i] = byte((i*31 + 17) & 0xff)
	}
	sum := sha256.Sum256(statePayload)
	wantHash := hex.EncodeToString(sum[:])

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var stderrBuf bytes.Buffer
	childPID, err := mgr.Upgrade(
		ctx,
		func(w io.Writer) error {
			_, wErr := io.Copy(w, bytes.NewReader(statePayload))
			return wErr
		},
		WithArgs("-test.run=^TestHotReloadHelperProcess$"),
		WithExtraEnv(
			helperEnvMode+"=ok",
			helperEnvFront+"="+frontPath,
		),
		WithStderr(&stderrBuf),
	)
	if err != nil {
		t.Fatalf("Upgrade failed: %v (stderr: %s)", err, stderrBuf.String())
	}
	if childPID <= 0 || childPID == os.Getpid() {
		t.Fatalf("unexpected childPID=%d (parent=%d)", childPID, os.Getpid())
	}

	t.Cleanup(func() {
		if p, findErr := os.FindProcess(childPID); findErr == nil {
			_ = p.Kill()
			_, _ = p.Wait()
		}
	})

	// Parent closes its listeners (entering drain). Because SetUnlinkOnClose(false)
	// is enforced, front.sock MUST remain on disk with the exact same inode.
	if err := mgr.Close(); err != nil {
		t.Fatalf("parent mgr.Close: %v", err)
	}

	afterID, err := statFileIdentity(frontPath)
	if err != nil {
		t.Fatalf("front.sock missing after parent Close: %v", err)
	}
	if afterID != origID {
		t.Fatalf("front.sock inode changed after parent Close: got %+v, want %+v", afterID, origID)
	}

	// Verify connection A (still served by parent) continues working seamlessly.
	if _, err := fmt.Fprintln(connA, "during-drain"); err != nil {
		t.Fatalf("write connA after upgrade: %v", err)
	}
	respA2, err := readerA.ReadString('\n')
	if err != nil {
		t.Fatalf("read connA after upgrade: %v", err)
	}
	wantA2 := fmt.Sprintf("PARENT:%d:during-drain\n", os.Getpid())
	if respA2 != wantA2 {
		t.Fatalf("connA after upgrade got %q, want %q", respA2, wantA2)
	}
	_ = connA.Close()
	parentConnsWG.Wait()

	// Verify new connection B on UDS front.sock is served by child with full 1 MiB state.
	connB, err := net.DialTimeout("unix", frontPath, 2*time.Second)
	if err != nil {
		t.Fatalf("dial connB to child UDS: %v", err)
	}
	defer connB.Close()
	if _, err := fmt.Fprintln(connB, "hello-child-uds"); err != nil {
		t.Fatalf("write connB: %v", err)
	}
	respB, err := bufio.NewReader(connB).ReadString('\n')
	if err != nil {
		t.Fatalf("read connB: %v", err)
	}
	wantB := fmt.Sprintf("CHILD:%d:%d:%s:hello-child-uds\n", childPID, stateSize, wantHash)
	if respB != wantB {
		t.Fatalf("connB got %q, want %q", respB, wantB)
	}

	// Verify new connection C on inherited TCP listener is also served by child.
	connC, err := net.DialTimeout("tcp", tunnelAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial connC to child TCP: %v", err)
	}
	defer connC.Close()
	readerC := bufio.NewReader(connC)
	if _, err := fmt.Fprintln(connC, "hello-child-tcp"); err != nil {
		t.Fatalf("write connC: %v", err)
	}
	respC, err := readerC.ReadString('\n')
	if err != nil {
		t.Fatalf("read connC: %v", err)
	}
	wantC := fmt.Sprintf("CHILD:%d:%d:%s:hello-child-tcp\n", childPID, stateSize, wantHash)
	if respC != wantC {
		t.Fatalf("connC got %q, want %q", respC, wantC)
	}

	// Ask child to exit cleanly and verify child's recovered listener also had
	// SetUnlinkOnClose(false) (front.sock still exists with same inode).
	if _, err := fmt.Fprintln(connC, "QUIT"); err != nil {
		t.Fatalf("write QUIT to child: %v", err)
	}
	bye, err := readerC.ReadString('\n')
	if err != nil || strings.TrimSpace(bye) != "BYE" {
		t.Fatalf("expected BYE from child, got %q (err=%v)", bye, err)
	}
	if p, findErr := os.FindProcess(childPID); findErr == nil {
		_, _ = p.Wait()
	}
	finalID, err := statFileIdentity(frontPath)
	if err != nil {
		t.Fatalf("front.sock removed when child closed recovered listener: %v", err)
	}
	if finalID != origID {
		t.Fatalf("front.sock inode changed after child exit: got %+v, want %+v", finalID, origID)
	}
}

func TestAdminSocketTakeoverAndDrain(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("admin socket test runs on linux")
	}

	startTagServer := func(ln net.Listener, tag string) {
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					_, _ = fmt.Fprintln(c, tag)
				}(conn)
			}
		}()
	}

	queryTag := func(t *testing.T, sockPath string) string {
		t.Helper()
		conn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
		if err != nil {
			t.Fatalf("dial %q: %v", sockPath, err)
		}
		defer conn.Close()
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			t.Fatalf("read %q: %v", sockPath, err)
		}
		return strings.TrimSpace(line)
	}

	t.Run("takeover_then_move_to_drain", func(t *testing.T) {
		dir := t.TempDir()
		adminPath := filepath.Join(dir, "admin.sock")

		oldMgr, err := NewAdminSocketManager(adminPath, 0o600)
		if err != nil {
			t.Fatalf("old NewAdminSocketManager: %v", err)
		}
		startTagServer(oldMgr.Listener(), "OLD")

		if got := queryTag(t, adminPath); got != "OLD" {
			t.Fatalf("initial admin.sock got %q, want OLD", got)
		}
		oldID, err := statFileIdentity(adminPath)
		if err != nil {
			t.Fatalf("stat old admin.sock: %v", err)
		}

		// New process atomically replaces admin.sock without FD inheritance.
		newMgr, err := NewAdminSocketManager(adminPath, 0o600)
		if err != nil {
			t.Fatalf("new NewAdminSocketManager: %v", err)
		}
		startTagServer(newMgr.Listener(), "NEW")

		newID, err := statFileIdentity(adminPath)
		if err != nil {
			t.Fatalf("stat new admin.sock: %v", err)
		}
		if newID == oldID {
			t.Fatalf("expected atomic replacement to change admin.sock inode")
		}
		if got := queryTag(t, adminPath); got != "NEW" {
			t.Fatalf("taken-over admin.sock got %q, want NEW", got)
		}

		// Old process moves its admin endpoint to edge-admin.<pid>.sock before drain.
		drainPath, err := oldMgr.MoveToDrainPath()
		if err != nil {
			t.Fatalf("MoveToDrainPath: %v", err)
		}
		wantBase := fmt.Sprintf("edge-admin.%d.sock", os.Getpid())
		if filepath.Base(drainPath) != wantBase {
			t.Fatalf("drain socket base = %q, want %q", filepath.Base(drainPath), wantBase)
		}
		if got := queryTag(t, drainPath); got != "OLD" {
			t.Fatalf("drain socket got %q, want OLD", got)
		}

		// Old process exits: edge-admin.<pid>.sock must be cleaned up, admin.sock must NOT be deleted!
		if err := oldMgr.Close(); err != nil {
			t.Fatalf("oldMgr.Close: %v", err)
		}
		if _, err := os.Lstat(drainPath); !os.IsNotExist(err) {
			t.Fatalf("expected drain socket %q to be removed, got err=%v", drainPath, err)
		}
		afterOldCloseID, err := statFileIdentity(adminPath)
		if err != nil {
			t.Fatalf("admin.sock disappeared after oldMgr.Close: %v", err)
		}
		if afterOldCloseID != newID {
			t.Fatalf("admin.sock inode changed after oldMgr.Close")
		}
		if got := queryTag(t, adminPath); got != "NEW" {
			t.Fatalf("admin.sock after old close got %q, want NEW", got)
		}

		// Normal shutdown of newMgr removes admin.sock because inode still matches.
		if err := newMgr.Close(); err != nil {
			t.Fatalf("newMgr.Close: %v", err)
		}
		if _, err := os.Lstat(adminPath); !os.IsNotExist(err) {
			t.Fatalf("expected admin.sock to be removed on normal close, got err=%v", err)
		}
	})

	t.Run("move_to_drain_before_takeover", func(t *testing.T) {
		dir := t.TempDir()
		adminPath := filepath.Join(dir, "admin.sock")

		oldMgr, err := NewAdminSocketManager(adminPath, 0o600)
		if err != nil {
			t.Fatalf("old NewAdminSocketManager: %v", err)
		}
		startTagServer(oldMgr.Listener(), "OLD")

		drainPath, err := oldMgr.MoveToDrainPath()
		if err != nil {
			t.Fatalf("MoveToDrainPath: %v", err)
		}

		newMgr, err := NewAdminSocketManager(adminPath, 0o600)
		if err != nil {
			t.Fatalf("new NewAdminSocketManager: %v", err)
		}
		defer newMgr.Close()
		startTagServer(newMgr.Listener(), "NEW")

		if got := queryTag(t, drainPath); got != "OLD" {
			t.Fatalf("drain socket got %q, want OLD", got)
		}
		if got := queryTag(t, adminPath); got != "NEW" {
			t.Fatalf("admin.sock got %q, want NEW", got)
		}

		if err := oldMgr.Close(); err != nil {
			t.Fatalf("oldMgr.Close: %v", err)
		}
		if _, err := os.Lstat(drainPath); !os.IsNotExist(err) {
			t.Fatalf("expected drain socket removed, got err=%v", err)
		}
		if got := queryTag(t, adminPath); got != "NEW" {
			t.Fatalf("admin.sock must remain served by NEW after old close, got %q", got)
		}
	})
}

func TestUpgradeRollbackOnChildFailure(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("upgrade rollback test runs on linux")
	}

	dir := t.TempDir()
	frontPath := filepath.Join(dir, "front.sock")

	mgr, err := NewManager()
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	ln, err := mgr.ListenUnix("front", frontPath, 0o660)
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = fmt.Fprintln(c, "PARENT_HEALTHY")
			}(conn)
		}
	}()

	verifyParentHealthy := func(t *testing.T) {
		t.Helper()
		conn, dialErr := net.DialTimeout("unix", frontPath, 2*time.Second)
		if dialErr != nil {
			t.Fatalf("parent listener unhealthy: %v", dialErr)
		}
		defer conn.Close()
		line, readErr := bufio.NewReader(conn).ReadString('\n')
		if readErr != nil || strings.TrimSpace(line) != "PARENT_HEALTHY" {
			t.Fatalf("unexpected parent response %q (err=%v)", line, readErr)
		}
	}

	largePayload := bytes.Repeat([]byte("A"), 1<<20)

	t.Run("child_reports_error", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		pid, upErr := mgr.Upgrade(
			ctx,
			func(w io.Writer) error {
				_, wErr := w.Write(largePayload)
				return wErr
			},
			WithArgs("-test.run=^TestHotReloadHelperProcess$"),
			WithExtraEnv(helperEnvMode+"=fail_ready"),
			WithStderr(io.Discard),
		)
		if upErr == nil {
			t.Fatalf("expected Upgrade error, got nil (pid=%d)", pid)
		}
		if !strings.Contains(upErr.Error(), "simulated init failure") {
			t.Fatalf("unexpected error: %v", upErr)
		}
		verifyParentHealthy(t)
	})

	t.Run("child_crashes", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		pid, upErr := mgr.Upgrade(
			ctx,
			func(w io.Writer) error {
				_, wErr := w.Write(largePayload)
				return wErr
			},
			WithArgs("-test.run=^TestHotReloadHelperProcess$"),
			WithExtraEnv(helperEnvMode+"=crash"),
			WithStderr(io.Discard),
		)
		if upErr == nil {
			t.Fatalf("expected Upgrade error on crash, got nil (pid=%d)", pid)
		}
		verifyParentHealthy(t)
	})

	t.Run("child_timeout", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		pid, upErr := mgr.Upgrade(
			ctx,
			func(w io.Writer) error {
				_, wErr := w.Write(largePayload)
				return wErr
			},
			WithArgs("-test.run=^TestHotReloadHelperProcess$"),
			WithExtraEnv(helperEnvMode+"=hang"),
			WithStderr(io.Discard),
		)
		if !errors.Is(upErr, context.DeadlineExceeded) {
			t.Fatalf("expected DeadlineExceeded, got %v (pid=%d)", upErr, pid)
		}
		verifyParentHealthy(t)
	})
}

func TestVerifySameUIDAndPeerCredListener(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("SO_PEERCRED test runs on linux")
	}

	dir := t.TempDir()
	sockPath := filepath.Join(dir, "cache-handoff.sock")

	ln, err := ListenPeerCredUnix(sockPath, 0o600)
	if err != nil {
		t.Fatalf("ListenPeerCredUnix: %v", err)
	}

	fi, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("socket perm = %o, want 0600", perm)
	}

	type acceptRes struct {
		conn *net.UnixConn
		cred PeerCred
		err  error
	}
	resCh := make(chan acceptRes, 1)
	go func() {
		c, cred, aErr := ln.AcceptVerified()
		resCh <- acceptRes{conn: c, cred: cred, err: aErr}
	}()

	clientConn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("DialUnix: %v", err)
	}
	defer clientConn.Close()

	res := <-resCh
	if res.err != nil {
		t.Fatalf("AcceptVerified: %v", res.err)
	}
	defer res.conn.Close()

	wantUID := uint32(os.Geteuid())
	wantGID := uint32(os.Getegid())
	wantPID := int32(os.Getpid())

	if res.cred.UID != wantUID || res.cred.GID != wantGID || res.cred.PID != wantPID {
		t.Fatalf("unexpected PeerCred %+v, want pid=%d uid=%d gid=%d", res.cred, wantPID, wantUID, wantGID)
	}

	// Direct VerifySameUID on both sides of the UnixConn pair.
	if cred, err := VerifySameUID(res.conn); err != nil {
		t.Fatalf("VerifySameUID(serverConn): %v", err)
	} else if cred.UID != wantUID {
		t.Fatalf("serverConn UID=%d, want %d", cred.UID, wantUID)
	}

	if cred, err := VerifySameUID(clientConn); err != nil {
		t.Fatalf("VerifySameUID(clientConn): %v", err)
	} else if cred.UID != wantUID {
		t.Fatalf("clientConn UID=%d, want %d", cred.UID, wantUID)
	}

	// Mismatched UID must return ErrPeerUIDMismatch.
	if _, err := VerifyUID(res.conn, wantUID+1); !errors.Is(err, ErrPeerUIDMismatch) {
		t.Fatalf("VerifyUID mismatch got %v, want ErrPeerUIDMismatch", err)
	}

	if err := ln.Close(); err != nil {
		t.Fatalf("ln.Close: %v", err)
	}
	if _, err := os.Lstat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected peercred socket to be cleaned up on Close, got err=%v", err)
	}
}

func TestParseInheritFDsAndLegacyFallback(t *testing.T) {
	t.Setenv(EnvInheritFDs, "")
	t.Setenv(EnvLegacyInheritFDs, "front=3,tunnel=4")

	mgr, err := NewManager()
	if err != nil {
		t.Fatalf("NewManager legacy fallback: %v", err)
	}
	if !mgr.HasInherited() {
		t.Fatalf("expected HasInherited=true from legacy env")
	}
	if mgr.inherited["front"] != 3 || mgr.inherited["tunnel"] != 4 {
		t.Fatalf("unexpected inherited map: %+v", mgr.inherited)
	}

	// Primary env overrides legacy env.
	t.Setenv(EnvInheritFDs, "api=5")
	mgr2, err := NewManager()
	if err != nil {
		t.Fatalf("NewManager primary env: %v", err)
	}
	if len(mgr2.inherited) != 1 || mgr2.inherited["api"] != 5 {
		t.Fatalf("expected primary env to override legacy, got %+v", mgr2.inherited)
	}

	// Malformed entries must fail.
	for _, bad := range []string{"badentry", "front=2", "front=abc", "a=3,a=4", "=3"} {
		if _, err := parseInheritFDs(bad); err == nil {
			t.Fatalf("expected parseInheritFDs(%q) to fail", bad)
		}
	}
}
