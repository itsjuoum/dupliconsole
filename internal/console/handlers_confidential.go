package console

import (
	"net/http"
	"time"
)

func (s *Server) confidentialGuard(w http.ResponseWriter, r *http.Request) bool {
	if !s.boolSetting(r.Context(), "security.confidential") {
		return false
	}
	if r.Method == http.MethodPost {
		s.redirect(w, r, "/machines", map[string][]string{"err": {"confidential_unavailable"}})
		return true
	}
	s.renderMessage(w, r, http.StatusForbidden, "Unavailable", "Unavailable in confidential processing mode",
		"Backup configurations and machine variables are disabled while confidential processing mode is enabled.")
	return true
}

func (s *Server) handleConfidentialMode(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	enabled := r.PostForm.Get("confidential_enabled") == "1"
	if err := s.store.SetSetting(ctx, "security.confidential", boolText(enabled)); err != nil {
		s.pageLoadError(w, r, "save confidential mode", err)
		return
	}
	now := time.Now().UTC()
	msg := "Confidential processing mode disabled"
	if enabled {
		msg = "Confidential processing mode enabled (reduced reporting, configurations disabled)"
	}
	_ = s.store.AddEvent(ctx, "warning", "security", "", msg, now)
	s.pushSettingsToConnected(ctx)
	s.redirect(w, r, "/settings#confidential", map[string][]string{"ok": {"confidential_saved"}})
}
