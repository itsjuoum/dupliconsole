package console

import (
	"context"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"dupliconsole/internal/wsproto"
)

const (
	wsReadLimit       = 1 << 20 // 1 MiB is ample for auth, control and ping traffic
	wsAuthTimeout     = 30 * time.Second
	wsIdleTimeout     = 150 * time.Second
	wsWriteTimeout    = 10 * time.Second
	dashboardName     = "DupliConsole"
	settingsReportOps = "Backup,RestoreTest"
)

var serverVersion = "dupliconsole/" + AppVersion

var ErrMachineOffline = errors.New("machine is not connected")

var wsUpgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	// Browsers never open this endpoint; Duplicati agents do not send an
	// Origin header. Allow non-browser clients, reject browser cross-origin
	// upgrades outright.
	CheckOrigin: func(r *http.Request) bool { return r.Header.Get("Origin") == "" },
}

// Hub tracks the single active remote-control connection per machine.
type Hub struct {
	store  *Store
	keys   *KeyManager
	signer *TokenSigner
	cfg    Config
	log    *slog.Logger
	notify func()
	mu     sync.Mutex
	conns  map[string]*machineConn
}

func NewHub(store *Store, keys *KeyManager, signer *TokenSigner, cfg Config, log *slog.Logger, notify func()) *Hub {
	return &Hub{store: store, keys: keys, signer: signer, cfg: cfg, log: log, notify: notify, conns: map[string]*machineConn{}}
}

func (h *Hub) IsConnected(machineID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, ok := h.conns[machineID]
	return ok
}

func (h *Hub) ConnectedIDs() map[string]bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make(map[string]bool, len(h.conns))
	for id := range h.conns {
		out[id] = true
	}
	return out
}

// Drop closes a machine's current connection without touching the database.
func (h *Hub) Drop(machineID, reason string) {
	h.mu.Lock()
	c := h.conns[machineID]
	delete(h.conns, machineID)
	h.mu.Unlock()
	if c != nil {
		c.closeWith(websocket.CloseNormalClosure, reason)
		h.log.Info("closed machine connection", "machine", machineID, "reason", reason)
		h.changed()
	}
}

// CloseAll closes every connection during shutdown.
func (h *Hub) CloseAll(reason string) {
	h.mu.Lock()
	conns := make([]*machineConn, 0, len(h.conns))
	for id, c := range h.conns {
		conns = append(conns, c)
		delete(h.conns, id)
	}
	h.mu.Unlock()
	for _, c := range conns {
		c.closeWith(websocket.CloseGoingAway, reason)
	}
}

func (h *Hub) changed() {
	if h.notify != nil {
		h.notify()
	}
}

type machineConn struct {
	hub        *Hub
	ws         *websocket.Conn
	machine    Machine
	clientID   string
	clientKey  *rsa.PublicKey
	serverKey  *ServerKey
	publicBase string

	writeMu   sync.Mutex
	closeOnce sync.Once
	done      chan struct{}

	ackMu          sync.Mutex
	pending        map[string]int64 // control message id -> settings version
	restoreMu      sync.Mutex
	pendingRestore map[string]chan wsproto.ControlResponse
}

func (c *machineConn) closeWith(code int, reason string) {
	c.closeOnce.Do(func() {
		close(c.done)
		if len(reason) > 120 {
			reason = reason[:120]
		}
		_ = c.ws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, reason), time.Now().Add(2*time.Second))
		_ = c.ws.Close()
	})
}

func (c *machineConn) send(env wsproto.Envelope) error {
	compact, err := wsproto.EncryptTransport(env, c.clientKey)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.ws.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
	return c.ws.WriteMessage(websocket.TextMessage, []byte(compact))
}

// HandleWebSocket upgrades the request and runs one agent connection until it
// closes. It is safe to call as an http.HandlerFunc; it never panics on bad
// client input.
func (h *Hub) HandleWebSocket(w http.ResponseWriter, r *http.Request) {
	ws, err := wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer ws.Close()
	ctx := r.Context()
	now := time.Now().UTC()
	publicBase := h.cfg.ExternalBase(r)

	serverKey, err := h.keys.EnsureActive(ctx, now)
	if err != nil {
		h.log.Error("load server key", "err", err)
		_ = ws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseInternalServerErr, "key error"), time.Now().Add(time.Second))
		return
	}

	c := &machineConn{
		hub: h, ws: ws, serverKey: serverKey, publicBase: publicBase,
		done: make(chan struct{}), pending: map[string]int64{}, pendingRestore: map[string]chan wsproto.ControlResponse{},
	}
	ws.SetReadLimit(wsReadLimit)

	challenge := uuid.NewString()
	welcomePayload, err := wsproto.NewEnvelope("server", "client", wsproto.TypeWelcome, challenge, wsproto.Welcome{
		PublicKeyHash:             serverKey.PublicKeyHash,
		MachineName:               dashboardName,
		ServerVersion:             serverVersion,
		SupportedProtocolVersions: []int{wsproto.ProtocolVersion},
	})
	if err != nil {
		return
	}
	welcome, err := json.Marshal(welcomePayload)
	if err != nil {
		return
	}
	_ = ws.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
	if err := ws.WriteMessage(websocket.TextMessage, welcome); err != nil {
		return
	}

	// --- authentication (first encrypted message) ---
	_ = ws.SetReadDeadline(time.Now().Add(wsAuthTimeout))
	mt, raw, err := ws.ReadMessage()
	if err != nil || mt != websocket.TextMessage {
		return
	}
	authEnv, err := wsproto.DecryptTransport(string(raw), serverKey.Private)
	if err != nil {
		h.protocolClose(ws, "invalid authentication message")
		return
	}
	if authEnv.Type != wsproto.TypeAuth || authEnv.MessageID != challenge || authEnv.From == "" {
		h.protocolClose(ws, "unexpected authentication message")
		return
	}
	var auth wsproto.AuthMessage
	if err := authEnv.PayloadJSON(&auth); err != nil || auth.ProtocolVersion != wsproto.ProtocolVersion {
		h.protocolClose(ws, "unsupported authentication payload")
		return
	}
	machineID, tokenID, ok := h.signer.VerifyMachineToken(auth.Token)
	if !ok {
		h.protocolClose(ws, "authentication failed")
		return
	}
	machine, err := h.store.GetMachine(ctx, machineID)
	if err != nil || machine.Status != StatusActive || subtle.ConstantTimeCompare([]byte(machine.TokenID), []byte(tokenID)) != 1 {
		h.protocolClose(ws, "authentication failed")
		return
	}
	clientKey, err := parseClientPublicKey(auth.PublicKey)
	if err != nil {
		h.protocolClose(ws, "invalid client key")
		return
	}

	c.machine = machine
	c.clientID = authEnv.From
	c.clientKey = clientKey

	// The auth result is encrypted to the client's per-connection key.
	authResult, err := wsproto.NewEnvelope("server", c.clientID, wsproto.TypeAuth, challenge, wsproto.AuthResultMessage{
		Accepted: true, WillReplaceToken: false, NewToken: nil,
	})
	if err != nil {
		return
	}
	if err := c.send(authResult); err != nil {
		return
	}

	if err := h.register(c, auth.Metadata, now); err != nil {
		h.log.Warn("register connection", "machine", machine.ID, "err", err)
		return
	}
	defer h.unregister(c)

	// Duplicati's updatesettings is a full replacement: when it omits
	// backupconfig:* keys, any backups managed by a previous console are
	// deleted. The connect metadata exposes the agent's current callback URLs.
	// If they belong to another console, wait for an explicit administrator
	// confirmation before sending our settings.
	reportURL := h.callbackURL(c.publicBase, "report", c.machine)
	activityURL := h.callbackURL(c.publicBase, "activity", c.machine)
	if legacyReportingURLs(auth.Metadata, reportURL, activityURL) && c.machine.ReportingState != "confirmed" {
		if c.machine.ReportingState != "paused" {
			if err := h.store.PauseMachineReporting(ctx, c.machine.ID, legacyReportingPauseReason); err != nil {
				h.log.Warn("record paused reporting", "machine", c.machine.ID, "err", err)
			} else {
				c.machine.ReportingState = "paused"
				_ = h.store.AddEvent(ctx, "warning", "control", c.machine.ID,
					fmt.Sprintf("Reporting setup paused for %s: the agent still reports to another console", c.machine.MachineName), time.Now().UTC())
			}
		}
		h.changed()
	} else if err := c.sendSettings(ctx, time.Now().UTC()); err != nil {
		h.log.Warn("send settings", "machine", machine.ID, "err", err)
		return
	} else {
		h.changed()
	}

	// --- authenticated message loop ---
	lastTouch := time.Now()
	for {
		_ = ws.SetReadDeadline(time.Now().Add(wsIdleTimeout))
		mt, raw, err := ws.ReadMessage()
		if err != nil {
			var ce *websocket.CloseError
			if errors.As(err, &ce) {
				h.log.Info("machine closed connection", "machine", machine.ID, "code", ce.Code, "reason", ce.Text)
			} else {
				h.log.Info("machine connection ended", "machine", machine.ID, "err", err)
			}
			return
		}
		if mt != websocket.TextMessage {
			h.protocolClose(ws, "text frames only")
			return
		}
		env, err := wsproto.DecryptTransport(string(raw), serverKey.Private)
		if err != nil {
			h.protocolClose(ws, "invalid encrypted message")
			return
		}
		if time.Since(lastTouch) > 30*time.Second {
			_ = h.store.TouchMachineSeen(ctx, machine.ID, time.Now().UTC())
			lastTouch = time.Now()
			h.changed()
		}
		switch env.Type {
		case wsproto.TypePing:
			pong, err := wsproto.NewEnvelope("server", c.clientID, wsproto.TypePong, env.MessageID, nil)
			if err != nil {
				return
			}
			if err := c.send(pong); err != nil {
				return
			}
		case wsproto.TypePong:
			// The agent only sends ping and answers nothing server-side.
		case wsproto.TypeControl:
			c.handleControlResponse(ctx, env, time.Now().UTC())
		case wsproto.TypeCommand:
			h.log.Info("ignoring agent-initiated command (not supported in v1)", "machine", machine.ID)
		default:
			h.log.Debug("ignoring envelope type", "machine", machine.ID, "type", env.Type)
		}
	}
}

func parseClientPublicKey(pemText string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return nil, errors.New("client key is not PEM")
	}
	if parsed, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		if key, ok := parsed.(*rsa.PublicKey); ok {
			if key.N == nil || key.N.BitLen() < 2048 {
				return nil, errors.New("client RSA key is too small")
			}
			return key, nil
		}
		return nil, errors.New("client key is not RSA")
	}
	if key, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		if key.N == nil || key.N.BitLen() < 2048 {
			return nil, errors.New("client RSA key is too small")
		}
		return key, nil
	}
	return nil, errors.New("client key is not a valid RSA public key")
}

func (h *Hub) protocolClose(ws *websocket.Conn, reason string) {
	_ = ws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.ClosePolicyViolation, reason), time.Now().Add(time.Second))
}

func (h *Hub) register(c *machineConn, metadata map[string]string, now time.Time) error {
	h.mu.Lock()
	old := h.conns[c.machine.ID]
	h.conns[c.machine.ID] = c
	h.mu.Unlock()

	if err := h.store.MachineConnected(context.Background(), c.machine.ID, metadata, now); err != nil {
		// Do not leave a half-registered socket in the hub or evict a healthy
		// previous connection when the database write failed.
		h.mu.Lock()
		if h.conns[c.machine.ID] == c {
			if old != nil {
				h.conns[c.machine.ID] = old
			} else {
				delete(h.conns, c.machine.ID)
			}
		}
		h.mu.Unlock()
		return err
	}
	if old != nil && old != c {
		// Newest connection wins; the old socket is told it was replaced so the
		// agent on the other end stops using it.
		old.closeWith(websocket.CloseNormalClosure, "replaced by a newer connection")
	}
	_ = h.store.AddEvent(context.Background(), "info", "connection", c.machine.ID, fmt.Sprintf("Connected: %s", c.machine.MachineName), now)
	h.log.Info("machine connected", "machine", c.machine.ID, "client", c.clientID)
	return nil
}

const legacyReportingPauseReason = "Reporting setup paused: this agent already reports to another console. Confirm to replace its reporting URLs; Duplicati's updatesettings is a full replacement for console-managed backup configurations."

// legacyReportingURLs reports whether the agent's current report or activity
// URL is set to something other than the callback URL DupliConsole would give
// it. Empty values are treated as a fresh agent.
func legacyReportingURLs(metadata map[string]string, reportURL, activityURL string) bool {
	check := func(key, ours string) bool {
		v := strings.TrimSpace(metadata[key])
		return v != "" && v != ours
	}
	return check("feature:additional-report-url", reportURL) || check("feature:additional-activity-url", activityURL)
}

// EnableReporting records the administrator's confirmation and pushes settings
// immediately when the machine is connected; otherwise the next connection does.
func (h *Hub) EnableReporting(ctx context.Context, machineID string) error {
	now := time.Now().UTC()
	if err := h.store.ConfirmMachineReporting(ctx, machineID); err != nil {
		return err
	}
	h.mu.Lock()
	c := h.conns[machineID]
	h.mu.Unlock()
	if c != nil {
		c.machine.ReportingState = "confirmed"
		if err := c.sendSettings(ctx, now); err != nil {
			h.log.Warn("send settings after confirmation", "machine", machineID, "err", err)
			c.closeWith(websocket.CloseGoingAway, "settings delivery failed")
		}
	}
	_ = h.store.AddEvent(ctx, "info", "control", machineID, "Reporting setup confirmed by administrator", now)
	h.changed()
	return nil
}

// PushSettings sends the current reporting settings and assigned backup
// configurations to an online machine. It is a no-op while the machine has no
// connection or reporting is paused for legacy-URL confirmation.
func (h *Hub) PushSettings(ctx context.Context, machineID string) error {
	h.mu.Lock()
	c := h.conns[machineID]
	h.mu.Unlock()
	if c == nil {
		return nil
	}
	if c.machine.ReportingState == "paused" {
		return nil
	}
	if err := c.sendSettings(ctx, time.Now().UTC()); err != nil {
		h.log.Warn("push settings to machine", "machine", machineID, "err", err)
		c.closeWith(websocket.CloseGoingAway, "settings delivery failed")
		return err
	}
	h.changed()
	return nil
}

// RunRestoreTest queues restore tests on a connected machine and returns the
// backup ids Duplicati accepted. The agent answers the control message with
// the accepted ids.
func (h *Hub) RunRestoreTest(ctx context.Context, machineID string, backupIDs []string) ([]string, error) {
	h.mu.Lock()
	c := h.conns[machineID]
	h.mu.Unlock()
	if c == nil {
		return nil, ErrMachineOffline
	}
	if len(backupIDs) == 0 {
		return nil, errors.New("no backup ids to test")
	}
	msgID := uuid.NewString()
	reply := make(chan wsproto.ControlResponse, 1)
	c.restoreMu.Lock()
	c.pendingRestore[msgID] = reply
	c.restoreMu.Unlock()
	defer func() {
		c.restoreMu.Lock()
		delete(c.pendingRestore, msgID)
		c.restoreMu.Unlock()
	}()
	env, err := wsproto.NewEnvelope("server", c.clientID, wsproto.TypeControl, msgID, wsproto.ControlRequest{
		Command:    wsproto.CommandRestoreTest,
		Parameters: map[string]string{wsproto.ParamBackupIDs: strings.Join(backupIDs, ",")},
	})
	if err != nil {
		return nil, err
	}
	if err := c.send(env); err != nil {
		return nil, err
	}
	timer := time.NewTimer(20 * time.Second)
	defer timer.Stop()
	select {
	case resp := <-reply:
		if !resp.Success {
			msg := "Duplicati rejected the restore test"
			if resp.ErrorMessage != nil && strings.TrimSpace(*resp.ErrorMessage) != "" {
				msg = *resp.ErrorMessage
			}
			return nil, errors.New(msg)
		}
		raw := strings.TrimSpace(resp.Output[wsproto.OutputQueuedBackupIDs])
		if raw == "" {
			return []string{}, nil
		}
		var out []string
		for _, id := range strings.Split(raw, ",") {
			if id = strings.TrimSpace(id); id != "" {
				out = append(out, id)
			}
		}
		return out, nil
	case <-c.done:
		return nil, ErrMachineOffline
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, errors.New("timed out waiting for the machine to queue the restore test")
	}
}

func (h *Hub) unregister(c *machineConn) {
	h.mu.Lock()
	current := h.conns[c.machine.ID]
	if current == c {
		delete(h.conns, c.machine.ID)
	}
	h.mu.Unlock()
	if current != c {
		// Replaced or revoked; the new owner or revoke action handles state.
		return
	}
	now := time.Now().UTC()
	_ = h.store.MachineDisconnected(context.Background(), c.machine.ID, now, "")
	_ = h.store.AddEvent(context.Background(), "info", "connection", c.machine.ID, fmt.Sprintf("Disconnected: %s", c.machine.MachineName), now)
	h.log.Info("machine disconnected", "machine", c.machine.ID)
	h.changed()
}

func (h *Hub) callbackURL(base, kind string, m Machine) string {
	secret := h.signer.CallbackSecret(m.ID, m.TokenID, kind)
	return base + "/remotecontrol/" + kind + "/" + m.ID + "/" + secret
}

func (c *machineConn) sendSettings(ctx context.Context, now time.Time) error {
	h := c.hub
	base := c.publicBase
	params := map[string]string{
		"reportingurl":     h.callbackURL(base, "report", c.machine),
		"activityurl":      h.callbackURL(base, "activity", c.machine),
		"dashboardurl":     base + "/",
		"reportoperations": settingsReportOps,
		"settingsversion":  strconv.FormatInt(now.UnixMilli(), 10),
	}
	configParams, err := BuildBackupConfigParams(ctx, h.store, c.machine, now)
	if err != nil {
		return err
	}
	for k, v := range configParams {
		params[k] = v
	}
	if confidential, _, _ := h.store.GetSetting(ctx, "security.confidential"); confidential == "1" {
		params["reducedreporting"] = "true"
	}
	if intervals, err := RestoreTestIntervalsForMachine(ctx, h.store, c.machine); err != nil {
		h.log.Warn("render restore test intervals", "machine", c.machine.ID, "err", err)
	} else if intervals != "" {
		params[wsproto.ParamRestoreTestIntervals] = intervals
	}
	version, _ := parseInt64(params["settingsversion"])
	msgID := uuid.NewString()
	env, err := wsproto.NewEnvelope("server", c.clientID, wsproto.TypeControl, msgID, wsproto.ControlRequest{
		Command: wsproto.CommandUpdateSettings, Parameters: params,
	})
	if err != nil {
		return err
	}
	c.ackMu.Lock()
	c.pending[msgID] = version
	c.ackMu.Unlock()
	if err := h.store.MachineSettingsSent(ctx, c.machine.ID, version); err != nil {
		h.log.Warn("record settings send", "machine", c.machine.ID, "err", err)
	}
	if err := c.send(env); err != nil {
		return err
	}
	h.log.Info("sent settings", "machine", c.machine.ID, "version", version)
	return nil
}

func (c *machineConn) handleControlResponse(ctx context.Context, env wsproto.Envelope, now time.Time) {
	h := c.hub
	var resp wsproto.ControlResponse
	if err := env.PayloadJSON(&resp); err != nil {
		h.log.Warn("invalid control response", "machine", c.machine.ID, "err", err)
		return
	}
	c.restoreMu.Lock()
	reply, isRestore := c.pendingRestore[env.MessageID]
	if isRestore {
		delete(c.pendingRestore, env.MessageID)
	}
	c.restoreMu.Unlock()
	if isRestore {
		select {
		case reply <- resp:
		default:
		}
		return
	}
	c.ackMu.Lock()
	version, tracked := c.pending[env.MessageID]
	if tracked {
		delete(c.pending, env.MessageID)
	}
	c.ackMu.Unlock()
	if !tracked {
		// Responses to a control message from before a reconnect are stale.
		return
	}
	success := resp.Success
	errMsg := ""
	if !resp.Success {
		if resp.ErrorMessage != nil {
			errMsg = clipRunes(*resp.ErrorMessage, 500)
		}
		if errMsg == "" {
			errMsg = "Client rejected settings"
		}
		_ = h.store.AddEvent(ctx, "warning", "control", c.machine.ID, fmt.Sprintf("Settings rejected by %s: %s", c.machine.MachineName, errMsg), now)
	} else if v, ok := parseInt64(resp.Output["settingsversion"]); ok && v > 0 && v != version {
		// The echoed version should match what we sent. Treat a mismatch as a
		// rejection so the UI does not claim settings are in sync.
		success = false
		errMsg = "Client acknowledged a different settings version"
		_ = h.store.AddEvent(ctx, "warning", "control", c.machine.ID, fmt.Sprintf("Settings rejected by %s: %s", c.machine.MachineName, errMsg), now)
	} else {
		_ = h.store.AddEvent(ctx, "info", "control", c.machine.ID, fmt.Sprintf("Settings acknowledged by %s", c.machine.MachineName), now)
	}
	if err := h.store.MachineSettingsAck(ctx, c.machine.ID, version, success, errMsg, now); err != nil {
		h.log.Warn("record settings ack", "machine", c.machine.ID, "err", err)
	}
	h.changed()
}
