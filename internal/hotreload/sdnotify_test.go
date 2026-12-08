package hotreload

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	sdNotifyHelperEnvGen   = "SDNOTIFY_TEST_HELPER_GEN"
	sdNotifyHelperEnvFront = "SDNOTIFY_TEST_HELPER_FRONT"
)

func TestSDNotifyUnset(t *testing.T) {
	t.Setenv(EnvNotifySocket, "")

	sent, err := SDNotify("READY=1")
	if err != nil {
		t.Fatalf("SDNotify with unset NOTIFY_SOCKET returned err=%v, want nil", err)
	}
	if sent {
		t.Fatalf("SDNotify with unset NOTIFY_SOCKET returned sent=true, want false")
	}

	if err := SDNotifyReady("Serving"); err != nil {
		t.Fatalf("SDNotifyReady with unset NOTIFY_SOCKET returned err=%v", err)
	}
	if err := SDNotifyReloading("Reloading"); err != nil {
		t.Fatalf("SDNotifyReloading with unset NOTIFY_SOCKET returned err=%v", err)
	}
	if err := SDNotifyMainPIDReady(12345, "Handover"); err != nil {
		t.Fatalf("SDNotifyMainPIDReady with unset NOTIFY_SOCKET returned err=%v", err)
	}
	if err := SDNotifyStopping("Draining"); err != nil {
		t.Fatalf("SDNotifyStopping with unset NOTIFY_SOCKET returned err=%v", err)
	}

	// Invalid PID must still be rejected even when NOTIFY_SOCKET is unset.
	for _, badPID := range []int{0, -1, -42} {
		if err := SDNotifyMainPIDReady(badPID, "bad"); err == nil {
			t.Fatalf("SDNotifyMainPIDReady(%d) returned nil, want error", badPID)
		}
	}
}

func TestSDNotifyValidation(t *testing.T) {
	for _, badAddr := range []string{"relative/notify.sock", "127.0.0.1:9999", "unix:///run/systemd/notify", "/", "@"} {
		t.Run("bad_addr_"+badAddr, func(t *testing.T) {
			t.Setenv(EnvNotifySocket, badAddr)
			sent, err := SDNotify("READY=1")
			if err == nil {
				t.Fatalf("SDNotify with NOTIFY_SOCKET=%q succeeded, want error", badAddr)
			}
			if sent {
				t.Fatalf("SDNotify with NOTIFY_SOCKET=%q returned sent=true", badAddr)
			}
		})
	}

	t.Run("empty_state", func(t *testing.T) {
		t.Setenv(EnvNotifySocket, filepath.Join(t.TempDir(), "notify.sock"))
		sent, err := SDNotify("")
		if !errors.Is(err, ErrEmptySDNotifyState) {
			t.Fatalf("SDNotify empty state got err=%v, want ErrEmptySDNotifyState", err)
		}
		if sent {
			t.Fatalf("SDNotify empty state returned sent=true")
		}
	})

	t.Run("nonexistent_socket", func(t *testing.T) {
		t.Setenv(EnvNotifySocket, filepath.Join(t.TempDir(), "does-not-exist.sock"))
		sent, err := SDNotify("READY=1")
		if err == nil {
			t.Fatalf("SDNotify to nonexistent socket succeeded, want error")
		}
		if sent {
			t.Fatalf("SDNotify to nonexistent socket returned sent=true")
		}
	})
}

func startMockNotifySocket(t *testing.T, addr string) (<-chan string, func()) {
	t.Helper()
	laddr := &net.UnixAddr{Name: addr, Net: "unixgram"}
	conn, err := net.ListenUnixgram("unixgram", laddr)
	if err != nil {
		t.Fatalf("ListenUnixgram(%q): %v", addr, err)
	}

	msgCh := make(chan string, 32)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, _, rErr := conn.ReadFromUnix(buf)
			if rErr != nil {
				return
			}
			msgCh <- string(buf[:n])
		}
	}()

	cleanup := func() {
		_ = conn.Close()
		<-done
		if strings.HasPrefix(addr, "/") {
			_ = os.Remove(addr)
		}
	}
	return msgCh, cleanup
}

func readMockNotifyMsg(t *testing.T, msgCh <-chan string) string {
	t.Helper()
	select {
	case msg := <-msgCh:
		return msg
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for sd_notify datagram")
		return ""
	}
}

func TestSDNotifyUnixgramFilesystemAndAbstract(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("unixgram sd_notify test runs on linux")
	}

	cases := []struct {
		name string
		addr func(t *testing.T) string
	}{
		{
			name: "filesystem_socket",
			addr: func(t *testing.T) string {
				return filepath.Join(t.TempDir(), "notify.sock")
			},
		},
		{
			name: "abstract_namespace_socket",
			addr: func(t *testing.T) string {
				return fmt.Sprintf("@edgefabric-sdnotify-test-%d-%d", os.Getpid(), time.Now().UnixNano())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := tc.addr(t)
			msgCh, cleanup := startMockNotifySocket(t, addr)
			defer cleanup()

			t.Setenv(EnvNotifySocket, addr)

			// 1. SDNotifyReady without status.
			if err := SDNotifyReady(""); err != nil {
				t.Fatalf("SDNotifyReady empty: %v", err)
			}
			if got := readMockNotifyMsg(t, msgCh); got != "READY=1" {
				t.Fatalf("SDNotifyReady empty got %q, want %q", got, "READY=1")
			}

			// 2. SDNotifyReady with newline/CR/NUL injection attempt in status.
			if err := SDNotifyReady("Serving\nMAINPID=999\r\nINJECT=1\x00tail"); err != nil {
				t.Fatalf("SDNotifyReady sanitized: %v", err)
			}
			wantReady := "READY=1\nSTATUS=Serving MAINPID=999  INJECT=1 tail"
			if got := readMockNotifyMsg(t, msgCh); got != wantReady {
				t.Fatalf("SDNotifyReady sanitized got %q, want %q", got, wantReady)
			}

			// 3. SDNotifyReloading with and without status (includes MONOTONIC_USEC= on Linux).
			if err := SDNotifyReloading(""); err != nil {
				t.Fatalf("SDNotifyReloading empty: %v", err)
			}
			gotReloadEmpty := readMockNotifyMsg(t, msgCh)
			linesEmpty := strings.Split(gotReloadEmpty, "\n")
			if len(linesEmpty) != 2 || linesEmpty[0] != "RELOADING=1" || !strings.HasPrefix(linesEmpty[1], "MONOTONIC_USEC=") {
				t.Fatalf("SDNotifyReloading empty got %q, want RELOADING=1\\nMONOTONIC_USEC=<usec>", gotReloadEmpty)
			}
			if usec, err := strconv.ParseUint(strings.TrimPrefix(linesEmpty[1], "MONOTONIC_USEC="), 10, 64); err != nil || usec == 0 {
				t.Fatalf("SDNotifyReloading empty invalid MONOTONIC_USEC in %q: err=%v usec=%d", gotReloadEmpty, err, usec)
			}

			if err := SDNotifyReloading("Spawning\nreplacement"); err != nil {
				t.Fatalf("SDNotifyReloading status: %v", err)
			}
			gotReloadStatus := readMockNotifyMsg(t, msgCh)
			linesStatus := strings.Split(gotReloadStatus, "\n")
			if len(linesStatus) != 3 || linesStatus[0] != "RELOADING=1" || !strings.HasPrefix(linesStatus[1], "MONOTONIC_USEC=") || linesStatus[2] != "STATUS=Spawning replacement" {
				t.Fatalf("SDNotifyReloading status got %q, want RELOADING=1\\nMONOTONIC_USEC=<usec>\\nSTATUS=Spawning replacement", gotReloadStatus)
			}

			// 4. SDNotifyMainPIDReady must be delivered in a SINGLE atomic datagram.
			if err := SDNotifyMainPIDReady(4242, ""); err != nil {
				t.Fatalf("SDNotifyMainPIDReady empty status: %v", err)
			}
			wantMainPID := "MAINPID=4242\nREADY=1"
			if got := readMockNotifyMsg(t, msgCh); got != wantMainPID {
				t.Fatalf("SDNotifyMainPIDReady empty status got %q, want %q", got, wantMainPID)
			}

			if err := SDNotifyMainPIDReady(5353, "Handover\r\ncomplete"); err != nil {
				t.Fatalf("SDNotifyMainPIDReady with status: %v", err)
			}
			wantMainPIDStatus := "MAINPID=5353\nREADY=1\nSTATUS=Handover  complete"
			if got := readMockNotifyMsg(t, msgCh); got != wantMainPIDStatus {
				t.Fatalf("SDNotifyMainPIDReady with status got %q, want %q", got, wantMainPIDStatus)
			}

			// 5. SDNotifyStopping with and without status.
			if err := SDNotifyStopping(""); err != nil {
				t.Fatalf("SDNotifyStopping empty: %v", err)
			}
			if got := readMockNotifyMsg(t, msgCh); got != "STOPPING=1" {
				t.Fatalf("SDNotifyStopping empty got %q, want %q", got, "STOPPING=1")
			}

			if err := SDNotifyStopping("Draining\nSSE"); err != nil {
				t.Fatalf("SDNotifyStopping status: %v", err)
			}
			wantStop := "STOPPING=1\nSTATUS=Draining SSE"
			if got := readMockNotifyMsg(t, msgCh); got != wantStop {
				t.Fatalf("SDNotifyStopping status got %q, want %q", got, wantStop)
			}

			// 6. NOTIFY_SOCKET must NEVER be unset by SDNotify.
			if cur := os.Getenv(EnvNotifySocket); cur != addr {
				t.Fatalf("NOTIFY_SOCKET mutated after SDNotify calls: got %q, want %q", cur, addr)
			}
		})
	}
}

func TestBuildChildEnvPreservesNotifySocket(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		EnvNotifySocket + "=/run/systemd/notify",
		EnvInheritFDs + "=front=3",
		EnvLegacyInheritFDs + "=front=3",
		EnvStateFD + "=4",
		EnvLegacyStateFD + "=4",
		EnvReadyFD + "=5",
		EnvLegacyReadyFD + "=5",
	}

	gen2Env := buildChildEnv(base, nil, "front=3,tunnel=4", 5, 6)
	gen3Env := buildChildEnv(gen2Env, nil, "front=3,tunnel=4", 5, 6)

	for name, env := range map[string][]string{"gen2": gen2Env, "gen3": gen3Env} {
		foundNotify := false
		for _, kv := range env {
			if kv == EnvNotifySocket+"=/run/systemd/notify" {
				foundNotify = true
			}
			if strings.HasPrefix(kv, EnvLegacyInheritFDs+"=") ||
				strings.HasPrefix(kv, EnvLegacyStateFD+"=") ||
				strings.HasPrefix(kv, EnvLegacyReadyFD+"=") {
				t.Fatalf("%s env should strip legacy hotreload var %q", name, kv)
			}
		}
		if !foundNotify {
			t.Fatalf("%s env lost %s: %v", name, EnvNotifySocket, env)
		}
	}
}

// TestSDNotifyUpgradeHelperProcess is invoked by TestSDNotifyMultiGenerationUpgrade
// via Manager.Upgrade self-exec to simulate Gen2 and Gen3 replacement processes.
func TestSDNotifyUpgradeHelperProcess(t *testing.T) {
	gen := os.Getenv(sdNotifyHelperEnvGen)
	if gen == "" {
		return
	}

	if os.Getenv(EnvNotifySocket) == "" {
		_ = NotifyReady(fmt.Errorf("gen%s: %s was not inherited", gen, EnvNotifySocket))
		os.Exit(1)
	}

	mgr, err := NewManager()
	if err != nil {
		_ = NotifyReady(fmt.Errorf("gen%s NewManager: %w", gen, err))
		os.Exit(1)
	}
	if !mgr.HasInherited() {
		_ = NotifyReady(fmt.Errorf("gen%s expected inherited listeners", gen))
		os.Exit(1)
	}

	if err := ReceiveState(func(r io.Reader) error {
		_, copyErr := io.Copy(io.Discard, r)
		return copyErr
	}); err != nil {
		_ = NotifyReady(fmt.Errorf("gen%s ReceiveState: %w", gen, err))
		os.Exit(1)
	}

	frontPath := os.Getenv(sdNotifyHelperEnvFront)
	frontLn, err := mgr.ListenUnix("front", frontPath, 0o660)
	if err != nil {
		_ = NotifyReady(fmt.Errorf("gen%s ListenUnix: %w", gen, err))
		os.Exit(1)
	}
	tunnelLn, err := mgr.ListenTCP("tunnel", "127.0.0.1:0")
	if err != nil {
		_ = NotifyReady(fmt.Errorf("gen%s ListenTCP: %w", gen, err))
		os.Exit(1)
	}
	_ = tunnelLn

	quitCh := make(chan struct{})
	var quitOnce sync.Once
	triggerQuit := func() {
		quitOnce.Do(func() { close(quitCh) })
	}

	go func() {
		for {
			conn, acceptErr := frontLn.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					line := strings.TrimSpace(sc.Text())
					switch line {
					case "WHOAMI":
						_, _ = fmt.Fprintf(c, "GEN%s:%d:%s\n", gen, os.Getpid(), os.Getenv(EnvNotifySocket))
					case "SEND_READY":
						if nErr := SDNotifyReady(fmt.Sprintf("gen%s pid=%d", gen, os.Getpid())); nErr != nil {
							_, _ = fmt.Fprintf(c, "ERR:%v\n", nErr)
						} else {
							_, _ = fmt.Fprintln(c, "OK")
						}
					case "UPGRADE_TO_GEN3":
						if nErr := SDNotifyReloading(fmt.Sprintf("gen2 pid=%d upgrading to gen3", os.Getpid())); nErr != nil {
							_, _ = fmt.Fprintf(c, "ERR:reloading:%v\n", nErr)
							return
						}
						ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
						gen3PID, upErr := mgr.Upgrade(
							ctx,
							func(w io.Writer) error {
								_, wErr := io.WriteString(w, "gen2-to-gen3-state")
								return wErr
							},
							WithArgs("-test.run=^TestSDNotifyUpgradeHelperProcess$"),
							WithExtraEnv(
								sdNotifyHelperEnvGen+"=3",
								sdNotifyHelperEnvFront+"="+frontPath,
							),
							WithStderr(io.Discard),
						)
						cancel()
						if upErr != nil {
							_, _ = fmt.Fprintf(c, "ERR:upgrade:%v\n", upErr)
							return
						}
						if nErr := SDNotifyMainPIDReady(gen3PID, fmt.Sprintf("gen2->gen3 pid=%d", gen3PID)); nErr != nil {
							_, _ = fmt.Fprintf(c, "ERR:mainpid:%v\n", nErr)
							return
						}
						_, _ = fmt.Fprintf(c, "UPGRADED:%d\n", gen3PID)
						triggerQuit()
						return
					case "QUIT":
						_, _ = fmt.Fprintln(c, "BYE")
						triggerQuit()
						return
					}
				}
			}(conn)
		}
	}()

	if err := NotifyReady(nil); err != nil {
		os.Exit(1)
	}

	select {
	case <-quitCh:
	case <-time.After(20 * time.Second):
	}
	_ = mgr.Close()
	os.Exit(0)
}

func TestSDNotifyMultiGenerationUpgrade(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("multi-generation sd_notify upgrade test runs on linux")
	}

	cases := []struct {
		name string
		addr func(t *testing.T) string
	}{
		{
			name: "filesystem_notify_socket",
			addr: func(t *testing.T) string {
				return filepath.Join(t.TempDir(), "notify.sock")
			},
		},
		{
			name: "abstract_notify_socket",
			addr: func(t *testing.T) string {
				return fmt.Sprintf("@edgefabric-multigen-test-%d-%d", os.Getpid(), time.Now().UnixNano())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			notifyAddr := tc.addr(t)
			msgCh, cleanupNotify := startMockNotifySocket(t, notifyAddr)
			defer cleanupNotify()

			t.Setenv(EnvNotifySocket, notifyAddr)

			dir := t.TempDir()
			frontPath := filepath.Join(dir, "front.sock")

			mgr, err := NewManager()
			if err != nil {
				t.Fatalf("Gen1 NewManager: %v", err)
			}
			defer mgr.Close()

			if _, err := mgr.ListenUnix("front", frontPath, 0o660); err != nil {
				t.Fatalf("Gen1 ListenUnix: %v", err)
			}
			if _, err := mgr.ListenTCP("tunnel", "127.0.0.1:0"); err != nil {
				t.Fatalf("Gen1 ListenTCP: %v", err)
			}

			// Gen1 signals READY=1.
			gen1PID := os.Getpid()
			if err := SDNotifyReady(fmt.Sprintf("gen1 pid=%d", gen1PID)); err != nil {
				t.Fatalf("Gen1 SDNotifyReady: %v", err)
			}
			wantGen1Ready := fmt.Sprintf("READY=1\nSTATUS=gen1 pid=%d", gen1PID)
			if got := readMockNotifyMsg(t, msgCh); got != wantGen1Ready {
				t.Fatalf("Gen1 READY got %q, want %q", got, wantGen1Ready)
			}

			// Gen1 signals RELOADING=1 and upgrades to Gen2.
			if err := SDNotifyReloading("gen1 upgrading to gen2"); err != nil {
				t.Fatalf("Gen1 SDNotifyReloading: %v", err)
			}
			if got := readMockNotifyMsg(t, msgCh); !strings.HasPrefix(got, "RELOADING=1\nMONOTONIC_USEC=") || !strings.HasSuffix(got, "\nSTATUS=gen1 upgrading to gen2") {
				t.Fatalf("Gen1 RELOADING got %q", got)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			var stderrBuf bytes.Buffer
			gen2PID, err := mgr.Upgrade(
				ctx,
				func(w io.Writer) error {
					_, wErr := io.WriteString(w, "gen1-to-gen2-state")
					return wErr
				},
				WithArgs("-test.run=^TestSDNotifyUpgradeHelperProcess$"),
				WithExtraEnv(
					sdNotifyHelperEnvGen+"=2",
					sdNotifyHelperEnvFront+"="+frontPath,
				),
				WithStderr(&stderrBuf),
			)
			if err != nil {
				t.Fatalf("Gen1->Gen2 Upgrade failed: %v (stderr: %s)", err, stderrBuf.String())
			}
			t.Cleanup(func() {
				if p, findErr := os.FindProcess(gen2PID); findErr == nil {
					_ = p.Kill()
				}
			})

			// Gen1 atomically hands over MAINPID=gen2PID + READY=1, then closes its listeners.
			if err := SDNotifyMainPIDReady(gen2PID, fmt.Sprintf("gen1->gen2 pid=%d", gen2PID)); err != nil {
				t.Fatalf("Gen1 SDNotifyMainPIDReady: %v", err)
			}
			wantGen1Handover := fmt.Sprintf("MAINPID=%d\nREADY=1\nSTATUS=gen1->gen2 pid=%d", gen2PID, gen2PID)
			if got := readMockNotifyMsg(t, msgCh); got != wantGen1Handover {
				t.Fatalf("Gen1->Gen2 handover got %q, want %q", got, wantGen1Handover)
			}
			if err := mgr.Close(); err != nil {
				t.Fatalf("Gen1 mgr.Close: %v", err)
			}

			// Talk to Gen2 on front.sock and verify it inherited NOTIFY_SOCKET.
			dialCmd := func(cmd string) string {
				t.Helper()
				conn, dErr := net.DialTimeout("unix", frontPath, 2*time.Second)
				if dErr != nil {
					t.Fatalf("dial front.sock for %q: %v", cmd, dErr)
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
				if _, wErr := fmt.Fprintln(conn, cmd); wErr != nil {
					t.Fatalf("write %q: %v", cmd, wErr)
				}
				line, rErr := bufio.NewReader(conn).ReadString('\n')
				if rErr != nil {
					t.Fatalf("read response to %q: %v", cmd, rErr)
				}
				return strings.TrimSpace(line)
			}

			wantGen2Who := fmt.Sprintf("GEN2:%d:%s", gen2PID, notifyAddr)
			if got := dialCmd("WHOAMI"); got != wantGen2Who {
				t.Fatalf("Gen2 WHOAMI got %q, want %q", got, wantGen2Who)
			}

			// Trigger Gen2 -> Gen3 upgrade; Gen2 sends RELOADING=1 and MAINPID=<gen3PID>\nREADY=1.
			upResp := dialCmd("UPGRADE_TO_GEN3")
			if !strings.HasPrefix(upResp, "UPGRADED:") {
				t.Fatalf("Gen2->Gen3 upgrade failed: %q", upResp)
			}
			gen3PID, err := strconv.Atoi(strings.TrimPrefix(upResp, "UPGRADED:"))
			if err != nil || gen3PID <= 0 || gen3PID == gen2PID {
				t.Fatalf("invalid gen3PID from %q (err=%v)", upResp, err)
			}
			t.Cleanup(func() {
				if p, findErr := os.FindProcess(gen3PID); findErr == nil {
					_ = p.Kill()
				}
			})

			wantGen2ReloadSuffix := fmt.Sprintf("\nSTATUS=gen2 pid=%d upgrading to gen3", gen2PID)
			if got := readMockNotifyMsg(t, msgCh); !strings.HasPrefix(got, "RELOADING=1\nMONOTONIC_USEC=") || !strings.HasSuffix(got, wantGen2ReloadSuffix) {
				t.Fatalf("Gen2 RELOADING got %q, want RELOADING=1\\nMONOTONIC_USEC=<usec>%s", got, wantGen2ReloadSuffix)
			}
			wantGen2Handover := fmt.Sprintf("MAINPID=%d\nREADY=1\nSTATUS=gen2->gen3 pid=%d", gen3PID, gen3PID)
			if got := readMockNotifyMsg(t, msgCh); got != wantGen2Handover {
				t.Fatalf("Gen2->Gen3 handover got %q, want %q", got, wantGen2Handover)
			}

			// Wait briefly for Gen2 to close its listener so front.sock is exclusively served by Gen3.
			var gen3Who string
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				gen3Who = dialCmd("WHOAMI")
				if strings.HasPrefix(gen3Who, "GEN3:") {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			wantGen3Who := fmt.Sprintf("GEN3:%d:%s", gen3PID, notifyAddr)
			if gen3Who != wantGen3Who {
				t.Fatalf("Gen3 WHOAMI got %q, want %q", gen3Who, wantGen3Who)
			}

			// Verify Gen3 can also send READY=1 over the inherited NOTIFY_SOCKET.
			if got := dialCmd("SEND_READY"); got != "OK" {
				t.Fatalf("Gen3 SEND_READY got %q, want OK", got)
			}
			wantGen3Ready := fmt.Sprintf("READY=1\nSTATUS=gen3 pid=%d", gen3PID)
			if got := readMockNotifyMsg(t, msgCh); got != wantGen3Ready {
				t.Fatalf("Gen3 READY got %q, want %q", got, wantGen3Ready)
			}

			// Cleanly shut down Gen3.
			if got := dialCmd("QUIT"); got != "BYE" {
				t.Fatalf("Gen3 QUIT got %q, want BYE", got)
			}
		})
	}
}
