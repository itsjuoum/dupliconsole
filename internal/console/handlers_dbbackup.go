package console

import (
	"crypto/subtle"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func (s *Server) adminUpload(maxBytes int64, errorRoute, errorCode string, next authedHandler) http.HandlerFunc {
	return s.requireAdminPage(func(w http.ResponseWriter, r *http.Request) {
		sess := sessionFromCtx(r)
		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			s.redirect(w, r, errorRoute, map[string][]string{"err": {errorCode}})
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(sess.CSRF)) != 1 {
			http.Error(w, "invalid CSRF token", http.StatusForbidden)
			return
		}
		next(w, r, sess)
	})
}

func (s *Server) handleRunPrune(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	now := time.Now().UTC()
	days := s.retentionDays(ctx)
	if err := s.store.Prune(ctx, now, days); err != nil {
		s.pageLoadError(w, r, "run retention cleanup", err)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "system", "", fmt.Sprintf("Retention cleanup ran manually (keep %d days)", days), now)
	s.redirect(w, r, "/settings#database", map[string][]string{"ok": {"database_pruned"}})
}

func (s *Server) handleClearResolvedAlerts(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	now := time.Now().UTC()
	cutoff := now.AddDate(0, 0, -s.retentionDays(ctx))
	n, err := s.store.ClearResolvedAlerts(ctx, cutoff)
	if err != nil {
		s.pageLoadError(w, r, "clear resolved alerts", err)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "system", "", fmt.Sprintf("Cleared %d resolved alert(s) older than retention cleanup", n), now)
	s.redirect(w, r, "/settings#database", map[string][]string{"ok": {"alerts_cleared"}})
}

func (s *Server) handleNtfyQR(w http.ResponseWriter, r *http.Request) {
	n := s.notificationSettings(r.Context())
	server, topic := strings.TrimSpace(n.NtfyServer), strings.TrimSpace(n.NtfyTopic)
	if server == "" || topic == "" {
		http.NotFound(w, r)
		return
	}
	subscribeURL := strings.TrimRight(server, "/") + "/" + url.PathEscape(topic)
	png, err := ntfyQRPNG(subscribeURL)
	if err != nil {
		http.Error(w, "could not generate QR code", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(png)
}

func (s *Server) handleDatabaseBackup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	path, err := s.store.BackupSnapshot(ctx)
	if err != nil {
		s.log.Error("database backup snapshot failed", "err", err)
		s.redirect(w, r, "/settings#database", map[string][]string{"err": {"database_backup_failed"}})
		return
	}
	defer os.Remove(path)
	f, err := os.Open(path)
	if err != nil {
		s.log.Error("open database backup snapshot", "err", err)
		s.redirect(w, r, "/settings#database", map[string][]string{"err": {"database_backup_failed"}})
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		s.redirect(w, r, "/settings#database", map[string][]string{"err": {"database_backup_failed"}})
		return
	}
	filename := "dupliconsole-backup-" + time.Now().UTC().Format("20060102-150405") + ".db"
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.Header().Set("Cache-Control", "no-store")
	_ = s.store.AddEvent(ctx, "info", "security", "", "Database backup downloaded", time.Now().UTC())
	http.ServeContent(w, r, filename, info.ModTime(), f)
}

func (s *Server) handleDatabaseRestore(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	file, header, err := r.FormFile("database")
	if err != nil {
		s.redirect(w, r, "/settings#database", map[string][]string{"err": {"database_restore_invalid"}})
		return
	}
	defer file.Close()
	if header.Size <= 0 || header.Size > 512<<20 {
		s.redirect(w, r, "/settings#database", map[string][]string{"err": {"database_restore_invalid"}})
		return
	}
	dir := filepath.Dir(s.store.path)
	tmp, err := os.CreateTemp(dir, "restore-upload-*.db")
	if err != nil {
		s.pageLoadError(w, r, "stage database restore", err)
		return
	}
	tmpPath := tmp.Name()
	success := false
	defer func() {
		_ = tmp.Close()
		if !success {
			_ = os.Remove(tmpPath)
		}
	}()
	_ = tmp.Chmod(0o600)
	if _, err := io.Copy(tmp, io.LimitReader(file, 512<<20)); err != nil {
		s.redirect(w, r, "/settings#database", map[string][]string{"err": {"database_restore_invalid"}})
		return
	}
	if err := tmp.Close(); err != nil {
		s.redirect(w, r, "/settings#database", map[string][]string{"err": {"database_restore_invalid"}})
		return
	}
	if err := ValidateDatabaseFile(tmpPath); err != nil {
		s.log.Warn("rejected database restore upload", "err", err)
		s.redirect(w, r, "/settings#database", map[string][]string{"err": {"database_restore_invalid"}})
		return
	}
	pending := filepath.Join(dir, pendingRestoreName)
	_ = os.Remove(pending)
	if err := os.Rename(tmpPath, pending); err != nil {
		s.pageLoadError(w, r, "stage database restore", err)
		return
	}
	success = true
	_ = s.store.AddEvent(ctx, "warning", "security", "", "Database restore staged; restart required to apply", time.Now().UTC())
	s.redirect(w, r, "/settings#database", map[string][]string{"ok": {"database_restore_staged"}})
}
