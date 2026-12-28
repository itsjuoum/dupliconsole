package console

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"
)

const (
	registerBodyLimit  = 64 << 10
	callbackBodyLimit  = 2 << 20
	pendingLifetime    = 15 * time.Minute
	pendingRetrySecs   = 5
	pendingMaxRetries  = 100
	pendingMaxLifetime = 900
)

type registerRequest struct {
	InstanceID      string `json:"instanceId"`
	MachineID       string `json:"machineId"`
	MachineName     string `json:"machineName"`
	InstallID       string `json:"installId"`
	LocalTime       string `json:"localTime"`
	Version         string `json:"version"`
	PackageTypeID   string `json:"packageTypeId"`
	OperatingSystem string `json:"operatingSystem"`
	EnrollmentToken string `json:"enrollment_token"`
}

func cleanField(s string, maxRunes int) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s))
	return clipRunes(s, maxRunes)
}

func wsFromHTTPBase(base string) string {
	if strings.HasPrefix(base, "https://") {
		return "wss://" + strings.TrimPrefix(base, "https://")
	}
	return "ws://" + strings.TrimPrefix(base, "http://")
}

// claimedResponse builds the fields shared by an immediate registration
// response and a successful claim-status response.
func (s *Server) claimedResponse(ctx context.Context, m Machine, base string, envelope bool) (map[string]any, error) {
	certs, err := s.keys.Certificates(ctx, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	out := map[string]any{
		"jwt":                s.signer.MachineToken(m.ID, m.TokenID),
		"serverUrl":          wsFromHTTPBase(base) + "/remotecontrol/ws",
		"certificateUrl":     base + "/remotecontrol/certificates",
		"serverCertificates": certs,
		"localEncryptionKey": nil,
		"statusMessage":      "Machine enrolled",
	}
	if envelope {
		out["success"] = true
		out["settings"] = map[string]string{}
	}
	return out, nil
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if !s.registerLimiter.allow(clientLimitKey(r, s.cfg), time.Now().UTC()) {
		w.Header().Set("Retry-After", "60")
		writeJSONError(w, http.StatusTooManyRequests, "too many registration attempts; try again later")
		return
	}
	body, err := readBounded(w, r, registerBodyLimit)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "registration body is missing or too large")
		return
	}
	var req registerRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	machineID := cleanField(req.MachineID, 200)
	if machineID == "" {
		writeJSONError(w, http.StatusBadRequest, "machineId is required")
		return
	}
	now := time.Now().UTC()
	base := s.cfg.ExternalBase(r)
	name := cleanField(req.MachineName, 120)
	if name == "" {
		name = "Unnamed machine"
	}
	e := Enrollment{
		ID:          newRandomID(16),
		MachineID:   machineID,
		MachineName: name,
		InstallID:   cleanField(req.InstallID, 200),
		Version:     cleanField(req.Version, 100),
		OS:          cleanField(req.OperatingSystem, 100),
		PackageType: cleanField(req.PackageTypeID, 100),
		PayloadJSON: string(body),
		PublicBase:  base,
		CreatedAt:   now,
		ExpiresAt:   now.Add(pendingLifetime),
	}

	// Duplicati copies registration URL query parameters into the JSON body,
	// but the URL itself carries the token too; honor it directly so any client
	// posting the URL works. An invalid token is rejected, never downgraded to
	// pending.
	enrollmentToken := strings.TrimSpace(req.EnrollmentToken)
	if enrollmentToken == "" {
		enrollmentToken = strings.TrimSpace(r.URL.Query().Get("enrollment_token"))
	}
	if enrollmentToken != "" {
		tokenHash := sha256Hex(enrollmentToken)
		machineIDNew := newRandomID(16)
		tokenID := newRandomID(16)
		m, err := s.store.EnrollWithToken(r.Context(), tokenHash, e, machineIDNew, tokenID, now)
		switch {
		case err == nil:
			s.dropReplacedMachines(r.Context(), e.MachineID, m.ID, "replaced by a new enrollment")
			_ = s.store.AddEvent(r.Context(), "info", "enrollment", m.ID, fmt.Sprintf("Machine enrolled through a registration link: %s", m.MachineName), now)
			s.broker.Publish()
			resp, err := s.claimedResponse(r.Context(), m, base, false)
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, "could not load server certificates")
				return
			}
			writeJSON(w, http.StatusOK, resp)
			return
		case errors.Is(err, ErrTokenApprovalRequired):
			link, rerr := s.store.RedeemApprovalLink(r.Context(), tokenHash, now)
			if rerr != nil {
				switch {
				case errors.Is(rerr, ErrTokenUsed):
					writeJSONError(w, http.StatusUnauthorized, "this registration link has reached its use limit")
				default:
					writeJSONError(w, http.StatusUnauthorized, "invalid or expired registration link")
				}
				return
			}
			e.TokenID = link.ID
		case errors.Is(err, ErrTokenUsed):
			writeJSONError(w, http.StatusUnauthorized, "this registration link has reached its use limit")
			return
		default:
			writeJSONError(w, http.StatusUnauthorized, "invalid or expired registration link")
			return
		}
	}
	claimSecret := newSessionToken()
	statusSecret := newSessionToken()
	if err := s.store.CreatePendingEnrollment(r.Context(), e, sha256Hex(claimSecret), sha256Hex(statusSecret)); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "could not create enrollment")
		return
	}
	_ = s.store.AddEvent(r.Context(), "info", "enrollment", "", fmt.Sprintf("Enrollment pending approval: %s", name), now)
	s.broker.Publish()
	writeJSON(w, http.StatusOK, map[string]any{
		"claimLink":          base + "/claim/" + claimSecret,
		"statusLink":         base + "/remotecontrol/claim/" + statusSecret,
		"retrySeconds":       pendingRetrySecs,
		"maxRetries":         pendingMaxRetries,
		"maxLifetimeSeconds": pendingMaxLifetime,
	})
}

func (s *Server) handleClaimStatus(w http.ResponseWriter, r *http.Request) {
	if !s.claimLimiter.allow(clientLimitKey(r, s.cfg), time.Now().UTC()) {
		w.Header().Set("Retry-After", "2")
		writeJSONError(w, http.StatusTooManyRequests, "too many claim status requests; try again later")
		return
	}
	// The agent POSTs the same machine data to the status link; it is not
	// needed to identify the enrollment, but the body is still size-bounded.
	if _, err := readBounded(w, r, registerBodyLimit); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid claim request")
		return
	}
	secret := r.PathValue("secret")
	if secret == "" {
		writeJSONError(w, http.StatusNotFound, "unknown enrollment")
		return
	}
	now := time.Now().UTC()
	e, err := s.store.EnrollmentByStatusHash(r.Context(), sha256Hex(secret))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"success": false, "statusMessage": "Unknown enrollment"})
		return
	}
	switch e.Status {
	case enrollPending:
		if !e.ExpiresAt.After(now) {
			_ = s.store.Prune(r.Context(), now, 0)
			writeJSON(w, http.StatusGone, map[string]any{"success": false, "statusMessage": "Enrollment expired"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": false, "statusMessage": "Waiting for administrator approval"})
		return
	case enrollRejected:
		writeJSON(w, http.StatusForbidden, map[string]any{"success": false, "statusMessage": "Enrollment rejected"})
		return
	case enrollExpired:
		writeJSON(w, http.StatusGone, map[string]any{"success": false, "statusMessage": "Enrollment expired"})
		return
	case enrollApproved:
		// The approval carries no machine id; find the machine created by the
		// approval through this enrollment's owner record below.
	default:
		writeJSON(w, http.StatusGone, map[string]any{"success": false, "statusMessage": "Enrollment is no longer valid"})
		return
	}

	m, err := s.approvedEnrollmentMachine(r.Context(), e)
	if err != nil || m.Status != StatusActive {
		writeJSON(w, http.StatusGone, map[string]any{"success": false, "statusMessage": "Enrollment is no longer valid"})
		return
	}
	base := s.cfg.ExternalBase(r)
	// The public base used at claim time should not change the callbacks from
	// the base the registration came through when BASE_URL is configured. It
	// is already canonical in that case; otherwise use the current request.
	resp, err := s.claimedResponse(r.Context(), m, base, true)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "could not load server certificates")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// approvedEnrollmentMachine finds the active machine created when enrollment e
// was approved. ApproveEnrollment records the machine id derived from the
// enrollment id, which keeps the link between the two deterministic.
func (s *Server) approvedEnrollmentMachine(ctx context.Context, e Enrollment) (Machine, error) {
	return s.store.GetMachine(ctx, machineIDForEnrollment(e.ID))
}

func machineIDForEnrollment(enrollmentID string) string { return "m_" + enrollmentID }

func (s *Server) handleCertificates(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	if _, err := s.keys.EnsureActive(r.Context(), now); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "could not load certificates")
		return
	}
	certs, err := s.keys.Certificates(r.Context(), now)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "could not load certificates")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, certs)
}

func (s *Server) callbackMachine(w http.ResponseWriter, r *http.Request, kind string) (Machine, bool) {
	machineID := r.PathValue("machine")
	secret := r.PathValue("secret")
	if machineID == "" || secret == "" {
		http.NotFound(w, r)
		return Machine{}, false
	}
	m, err := s.store.GetMachine(r.Context(), machineID)
	if err != nil || m.Status != StatusActive || !s.signer.VerifyCallback(m.ID, m.TokenID, kind, secret) {
		http.NotFound(w, r)
		return Machine{}, false
	}
	return m, true
}

func (s *Server) handleReportCallback(w http.ResponseWriter, r *http.Request) {
	m, ok := s.callbackMachine(w, r, "report")
	if !ok {
		return
	}
	body, err := readBounded(w, r, callbackBodyLimit)
	if err != nil {
		http.Error(w, "report body is missing or too large", http.StatusBadRequest)
		return
	}
	now := time.Now().UTC()
	_, changed, err := s.store.IngestCompletion(r.Context(), m.ID, body, now)
	if err != nil {
		_ = s.store.AddEvent(r.Context(), "warning", "ingest", m.ID, fmt.Sprintf("Rejected a completion report from %s: %v", m.MachineName, err), now)
		s.broker.Publish()
		http.Error(w, "invalid completion report", http.StatusBadRequest)
		return
	}
	_ = s.store.TouchMachineSeen(r.Context(), m.ID, now)
	if changed {
		s.broker.Publish()
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleActivityCallback(w http.ResponseWriter, r *http.Request) {
	m, ok := s.callbackMachine(w, r, "activity")
	if !ok {
		return
	}
	body, err := readBounded(w, r, callbackBodyLimit)
	if err != nil {
		http.Error(w, "activity body is missing or too large", http.StatusBadRequest)
		return
	}
	now := time.Now().UTC()
	_, changed, err := s.store.IngestActivity(r.Context(), m.ID, body, now)
	if err != nil {
		_ = s.store.AddEvent(r.Context(), "warning", "ingest", m.ID, fmt.Sprintf("Rejected an activity report from %s: %v", m.MachineName, err), now)
		s.broker.Publish()
		http.Error(w, "invalid activity report", http.StatusBadRequest)
		return
	}
	_ = s.store.TouchMachineSeen(r.Context(), m.ID, now)
	if changed {
		s.broker.Publish()
	}
	w.WriteHeader(http.StatusNoContent)
}
