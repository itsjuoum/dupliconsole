package console

import (
	"context"
	"strings"
	"testing"
	"time"

	"dupliconsole/internal/wsproto"
)

func TestLegacyReportingURLDetection(t *testing.T) {
	ours := "https://console.example/remotecontrol/report/m1/secret"
	oursActivity := "https://console.example/remotecontrol/activity/m1/secret"
	cases := []struct {
		name string
		meta map[string]string
		want bool
	}{
		{"fresh agent", map[string]string{"feature:additional-report-url": "", "feature:additional-activity-url": ""}, false},
		{"missing keys", nil, false},
		{"our own URLs", map[string]string{"feature:additional-report-url": ours, "feature:additional-activity-url": oursActivity}, false},
		{"another console report URL", map[string]string{"feature:additional-report-url": "https://old.example/report"}, true},
		{"another console activity URL", map[string]string{"feature:additional-activity-url": "https://old.example/activity"}, true},
		{"one ours one foreign", map[string]string{"feature:additional-report-url": ours, "feature:additional-activity-url": "https://old.example/activity"}, true},
	}
	for _, tc := range cases {
		if got := legacyReportingURLs(tc.meta, ours, oursActivity); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestLegacyReportingPausesSettingsUntilAdminConfirms(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	now := time.Now().UTC()
	token := "dt1_legacy_flow"
	if _, err := a.store.CreateEnrollmentToken(context.Background(), "legacy", sha256Hex(token), tokenPrefix(token), now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	resp, claim := a.registerURLWithQuery("/remotecontrol/register?enrollment_token="+token, registerBody("legacy-machine", "Legacy Box"))
	if resp.StatusCode != 200 || claim.JWT == "" {
		t.Fatalf("enroll legacy machine: %d %+v", resp.StatusCode, claim)
	}

	ws := a.dial(t, claim.ServerURL)
	welcomeEnv, welcome := ws.readWelcome()
	for i := range claim.ServerCertificates {
		if claim.ServerCertificates[i].PublicKeyHash == welcome.PublicKeyHash {
			ws.server = parsePublicKey(t, claim.ServerCertificates[i].PublicKey)
		}
	}
	if ws.server == nil {
		t.Fatal("welcome key hash did not match claimed certificates")
	}
	auth, err := wsproto.NewEnvelope(ws.id, "server", wsproto.TypeAuth, welcomeEnv.MessageID, wsproto.AuthMessage{
		Token: claim.JWT, PublicKey: publicKeyPEM(t, &ws.priv.PublicKey), ClientVersion: "test-client",
		ProtocolVersion: wsproto.ProtocolVersion,
		Metadata: map[string]string{
			"machine-name": "Legacy Box", "machine-id": "legacy-machine",
			"feature:additional-report-url":   "https://old-console.example/report/abc",
			"feature:additional-activity-url": "https://old-console.example/activity/abc",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ws.send(auth)
	authEnv := ws.mustRead()
	var result wsproto.AuthResultMessage
	if err := authEnv.PayloadJSON(&result); err != nil || !result.Accepted {
		t.Fatalf("auth not accepted: %+v err=%v", result, err)
	}

	var machine map[string]any
	var machineID string
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_, machines := a.apiJSON("/api/v1/machines")
		machine = findMachine(t, machines, "Legacy Box")
		if machine["reportingState"] == "paused" {
			machineID = machine["id"].(string)
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if machineID == "" {
		t.Fatalf("machine reporting state was not paused: %+v", machine)
	}
	settings, _ := machine["settings"].(map[string]any)
	if settings["version"].(float64) != 0 || settings["ackedVersion"] != nil {
		t.Fatalf("settings were sent before confirmation: %+v", settings)
	}

	// The administrator confirmation triggers a settings push on the live
	// socket (or would deliver it on the next connection if offline).
	resp, body := a.postForm("/machines/"+machineID+"/enable-reporting", nil, true)
	if resp.StatusCode != 200 || !strings.Contains(string(body), "Reporting setup confirmed") {
		t.Fatalf("enable reporting: %d %.300s", resp.StatusCode, body)
	}
	controlEnv := ws.mustRead()
	if controlEnv.Type != wsproto.TypeControl {
		t.Fatalf("expected settings control after confirmation, got %+v", controlEnv)
	}
	var control wsproto.ControlRequest
	if err := controlEnv.PayloadJSON(&control); err != nil || control.Command != wsproto.CommandUpdateSettings {
		t.Fatalf("unexpected control: %+v err=%v", control, err)
	}
	ws.ackSettings(controlEnv.MessageID, control, true, "")
	ws.ping("legacy-ping")

	_, machines := a.apiJSON("/api/v1/machines")
	after := findMachine(t, machines, "Legacy Box")
	settings, _ = after["settings"].(map[string]any)
	if after["reportingState"] != "confirmed" || settings["ackedVersion"] == nil || settings["error"] != nil {
		t.Fatalf("reporting not confirmed/acknowledged: %+v", after)
	}
}
