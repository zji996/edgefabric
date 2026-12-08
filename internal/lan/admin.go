package lan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/zji996/edgefabric/internal/hotreload"
)

func (e *Engine) startAdminServer() error {
	mgr, err := hotreload.NewAdminSocketManager(e.cfg.AdminSocketPath, 0o600)
	if err != nil {
		return fmt.Errorf("lan: start admin socket: %w", err)
	}
	e.stateMu.Lock()
	e.adminMgr = mgr
	e.stateMu.Unlock()

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", e.handleAdminHealthz)
	mux.HandleFunc("/stats", e.handleAdminStats)
	mux.HandleFunc("/reload", e.handleAdminReload)
	mux.HandleFunc("/drain", e.handleAdminDrain)

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	e.stateMu.Lock()
	e.adminSrv = srv
	e.stateMu.Unlock()

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		if err := srv.Serve(mgr.Listener()); err != nil && !errors.Is(err, http.ErrServerClosed) {
			e.cfg.Logger.Debug("lan admin server stopped", "err", err)
		}
	}()
	return nil
}

func (e *Engine) handleAdminHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	st := e.Stats()
	status := http.StatusOK
	state := "ok"
	if st.Draining {
		status = http.StatusServiceUnavailable
		state = "draining"
	}
	writeAdminJSON(w, status, map[string]any{
		"status":          state,
		"draining":        st.Draining,
		"active_carriers": st.ActiveCarriers,
		"route_gen":       st.RouteGen,
	})
}

func (e *Engine) handleAdminStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeAdminJSON(w, http.StatusOK, e.Stats())
}

func (e *Engine) handleAdminReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	gen, err := e.ReloadRoutes()
	if err != nil {
		writeAdminJSON(w, http.StatusBadRequest, map[string]any{
			"error": err.Error(),
		})
		return
	}
	_, count := e.routes.SnapshotMeta()
	writeAdminJSON(w, http.StatusOK, map[string]any{
		"route_gen":   gen,
		"route_count": count,
	})
}

func (e *Engine) handleAdminDrain(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		drainCtx, cancel := context.WithTimeout(context.Background(), e.cfg.DrainTimeout)
		defer cancel()
		_ = e.EnterDrain(drainCtx)
	}()
	writeAdminJSON(w, http.StatusAccepted, map[string]any{
		"status": "draining",
	})
}

func writeAdminJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
