package console

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestEnrollmentTokenSingleUseAndLostResponseReplay(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	tokenHash := sha256Hex("dt1_example")
	if _, err := s.CreateEnrollmentToken(ctx, "lab", tokenHash, "dt1_example", now, now.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	e := Enrollment{MachineID: "reported-1", MachineName: "Box", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	first, err := s.EnrollWithToken(ctx, tokenHash, e, "machine-1", "token-1", now)
	if err != nil {
		t.Fatal(err)
	}
	if first.ID != "machine-1" || first.TokenID != "token-1" || first.Status != StatusActive {
		t.Fatalf("unexpected machine: %+v", first)
	}

	// A lost registration response may be retried with the same machine id for
	// one hour; it must return the same machine and token id.
	replay, err := s.EnrollWithToken(ctx, tokenHash, e, "machine-2", "token-2", now.Add(30*time.Minute))
	if err != nil {
		t.Fatalf("replay rejected: %v", err)
	}
	if replay.ID != first.ID || replay.TokenID != first.TokenID {
		t.Fatalf("replay created or rotated the machine: %+v", replay)
	}

	// The same token cannot enroll a different machine, or the same machine
	// after the one-hour replay window.
	other := e
	other.MachineID = "reported-other"
	other.MachineName = "Other"
	if _, err := s.EnrollWithToken(ctx, tokenHash, other, "machine-3", "token-3", now.Add(time.Minute)); !errors.Is(err, ErrTokenUsed) {
		t.Fatalf("token reused for another machine: %v", err)
	}
	if _, err := s.EnrollWithToken(ctx, tokenHash, e, "machine-4", "token-4", now.Add(2*time.Hour)); !errors.Is(err, ErrTokenUsed) {
		t.Fatalf("token replay after the grace window: %v", err)
	}

	// Unknown and expired tokens are rejected before touching machines.
	if _, err := s.EnrollWithToken(ctx, sha256Hex("unknown"), e, "machine-5", "token-5", now); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("unknown token error = %v", err)
	}
	expiredHash := sha256Hex("expired")
	if _, err := s.CreateEnrollmentToken(ctx, "expired", expiredHash, "expired", now.Add(-2*time.Hour), now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnrollWithToken(ctx, expiredHash, e, "machine-6", "token-6", now); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("expired token error = %v", err)
	}
}

func TestApprovalReplacesExistingMachineWithSameReportedID(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	old := seedMachine(t, s, now, "same-reported-id", "Old box")

	mkPending := func(id string) Enrollment {
		e := Enrollment{ID: id, MachineID: "same-reported-id", MachineName: "New box", OS: "Linux", CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute)}
		if err := s.CreatePendingEnrollment(ctx, e, sha256Hex("claim-"+id), sha256Hex("status-"+id)); err != nil {
			t.Fatal(err)
		}
		return e
	}
	mkPending("enroll-a")
	if err := s.RejectEnrollment(ctx, "enroll-a", now); err != nil {
		t.Fatal(err)
	}
	if err := s.RejectEnrollment(ctx, "enroll-a", now); !errors.Is(err, ErrEnrollState) {
		t.Fatalf("second rejection error = %v", err)
	}

	e2 := mkPending("enroll-b")
	newMachine, err := s.ApproveEnrollment(ctx, e2.ID, machineIDForEnrollment(e2.ID), "new-token-id", now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if newMachine.Status != StatusActive || newMachine.ID != machineIDForEnrollment(e2.ID) {
		t.Fatalf("unexpected approved machine: %+v", newMachine)
	}
	oldAfter, _ := s.GetMachine(ctx, old.ID)
	if oldAfter.Status != StatusRevoked || oldAfter.TokenID == old.TokenID {
		t.Fatalf("old machine was not revoked with a rotated token: %+v", oldAfter)
	}
	if _, err := s.ApproveEnrollment(ctx, e2.ID, "another-id", "another-token", now.Add(2*time.Minute)); !errors.Is(err, ErrEnrollState) {
		t.Fatalf("approving a non-pending enrollment: %v", err)
	}
	byClaim, err := s.EnrollmentByClaimHash(ctx, sha256Hex("claim-enroll-b"))
	if err != nil || byClaim.Status != enrollApproved {
		t.Fatalf("approved enrollment lookup: %+v, %v", byClaim, err)
	}

	// Expired pending enrollments cannot be approved.
	e3 := Enrollment{ID: "enroll-c", MachineID: "third", MachineName: "Late", CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour)}
	if err := s.CreatePendingEnrollment(ctx, e3, sha256Hex("claim-enroll-c"), sha256Hex("status-enroll-c")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApproveEnrollment(ctx, "enroll-c", machineIDForEnrollment("enroll-c"), "token-c", now); !errors.Is(err, ErrEnrollExpired) {
		t.Fatalf("expired enrollment error = %v", err)
	}
}

func TestCreateAdminOnlyOnceAndSessionsExpire(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	now := time.Now().UTC()
	if err := s.CreateAdmin(ctx, "hash", now); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateAdmin(ctx, "other", now); !errors.Is(err, ErrAlreadySetup) {
		t.Fatalf("second admin error = %v", err)
	}
	if has, _ := s.HasAdmin(ctx); !has {
		t.Fatal("admin missing")
	}
	admin, err := s.GetUserByUsername(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSession(ctx, "idhash", admin.ID, "csrf", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	sess, err := s.GetSession(ctx, "idhash", now.Add(30*time.Minute))
	if err != nil || sess.CSRF != "csrf" {
		t.Fatalf("session lookup: %+v, %v", sess, err)
	}
	if _, err := s.GetSession(ctx, "idhash", now.Add(2*time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired session accepted: %v", err)
	}
}
