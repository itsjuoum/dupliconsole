package console

import (
	"context"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"
)

var inviteURLPattern = regexp.MustCompile(`id="new-invite-url"[^>]*value="([^"]+)"`)

func TestTeamsSharedGrantsAndEffectiveAccess(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	m1 := seedMachine(t, a.store, t0, "team-nas-1", "Office NAS")
	m2 := seedMachine(t, a.store, t0, "team-nas-2", "Home NAS")
	if err := a.store.SetMachineProfile(ctx, m1.ID, "", "", "Office"); err != nil {
		t.Fatal(err)
	}
	if err := a.store.SetMachineProfile(ctx, m2.ID, "", "", "Home"); err != nil {
		t.Fatal(err)
	}
	hash, err := hashPassword("reader-password")
	if err != nil {
		t.Fatal(err)
	}
	user, err := a.store.CreateUser(ctx, "teamreader", hash, RoleUser, t0)
	if err != nil {
		t.Fatal(err)
	}

	resp, page := a.postForm("/teams", map[string][]string{"name": {"Night shift"}}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Team created") || !strings.Contains(string(page), "Night shift") {
		t.Fatalf("create team = %d %.300s", resp.StatusCode, page)
	}
	teams, err := a.store.ListTeams(ctx)
	if err != nil || len(teams) != 1 {
		t.Fatalf("teams = %+v err=%v", teams, err)
	}
	team := teams[0]
	// Duplicate team names are refused.
	resp, page = a.postForm("/teams", map[string][]string{"name": {"night shift"}}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "already exists") {
		t.Fatalf("duplicate team = %d %.200s", resp.StatusCode, page)
	}
	resp, page = a.postForm("/teams/"+itoa(team.ID), map[string][]string{
		"name": {"Night shift"}, "members": {itoa(user.ID)}, "groups": {"Office"},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Team updated") {
		t.Fatalf("update team = %d %.300s", resp.StatusCode, page)
	}
	members, _ := a.store.TeamMemberIDs(ctx, team.ID)
	grants, _ := a.store.TeamGrants(ctx, team.ID)
	if len(members) != 1 || members[0] != user.ID || len(grants) != 1 || grants[0].Scope != "group" || grants[0].Value != "Office" {
		t.Fatalf("team members=%v grants=%+v", members, grants)
	}

	// Team grant alone restricts the regular user to the Office machine.
	client := newBrowserClient(t)
	loginTestClient(t, a, client, "teamreader", "reader-password")
	resp, body := clientGet(t, client, a.url("/machines"))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Office NAS") || strings.Contains(string(body), "Home NAS") {
		t.Fatalf("team-scoped machines page = %d", resp.StatusCode)
	}
	// Direct grants add to team grants (union).
	if err := a.store.SetUserGrants(ctx, user.ID, nil, []string{m2.ID}); err != nil {
		t.Fatal(err)
	}
	resp, body = clientGet(t, client, a.url("/machines"))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Office NAS") || !strings.Contains(string(body), "Home NAS") {
		t.Fatalf("union-scoped machines page = %d", resp.StatusCode)
	}
	// Deleting the team removes its grant; direct Home access remains.
	resp, page = a.postForm("/teams/"+itoa(team.ID)+"/delete", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Team deleted") {
		t.Fatalf("delete team = %d %.200s", resp.StatusCode, page)
	}
	resp, body = clientGet(t, client, a.url("/machines"))
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), "Office NAS") || !strings.Contains(string(body), "Home NAS") {
		t.Fatalf("post-delete machines page = %d", resp.StatusCode)
	}
}

func TestInvitationCreateAcceptAndRevoke(t *testing.T) {
	a := newTestApp(t, "")
	a.setupAdmin()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	m1 := seedMachine(t, a.store, t0, "invite-nas-1", "Invite NAS")
	m2 := seedMachine(t, a.store, t0, "invite-nas-2", "Other NAS")
	if err := a.store.SetMachineProfile(ctx, m1.ID, "", "", "Office"); err != nil {
		t.Fatal(err)
	}
	team, err := a.store.CreateTeam(ctx, "Field team", t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.store.UpdateTeam(ctx, team.ID, team.Name, nil, []string{"Office"}, nil); err != nil {
		t.Fatal(err)
	}

	resp, page := a.postForm("/invitations", map[string][]string{
		"email": {"invitee@example.com"}, "username": {"invitee"}, "role": {"user"}, "expiry_hours": {"72"},
		"machines": {m2.ID}, "teams": {itoa(team.ID)},
	}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Invitation created") {
		t.Fatalf("create invitation = %d %.300s", resp.StatusCode, page)
	}
	m := inviteURLPattern.FindSubmatch(page)
	if m == nil {
		t.Fatalf("invite link not revealed")
	}
	inviteURL := string(m[1])
	token := inviteURL[strings.LastIndex(inviteURL, "/")+1:]
	if !strings.HasPrefix(token, "dti_") {
		t.Fatalf("invite token = %q", token)
	}
	invs, _ := a.store.ListInvitations(ctx)
	if len(invs) != 1 || invs[0].Email != "invitee@example.com" || invs[0].Username != "invitee" || len(invs[0].Teams) != 1 || len(invs[0].Grants) != 1 {
		t.Fatalf("stored invitation = %+v", invs)
	}
	if !strings.Contains(string(page), "Pending") || !strings.Contains(string(page), "invitee@example.com") {
		t.Fatalf("users page invitation list missing")
	}

	// Invalid invitation input is refused.
	resp, page = a.postForm("/invitations", map[string][]string{"email": {"not-an-email"}, "role": {"user"}, "expiry_hours": {"72"}}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "valid email") {
		t.Fatalf("invalid invite email = %d %.200s", resp.StatusCode, page)
	}

	// Anonymous invitee opens the link and creates their account.
	anon := newBrowserClient(t)
	resp, body := clientGet(t, anon, inviteURL)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Accept invitation") || !strings.Contains(string(body), `value="invitee"`) {
		t.Fatalf("invite page = %d %.300s", resp.StatusCode, body)
	}
	postResp, err := anon.PostForm(inviteURL, map[string][]string{
		"username": {"invitee"}, "password": {"invite-password"}, "confirm_password": {"invite-password"},
	})
	if err != nil {
		t.Fatal(err)
	}
	postBody, _ := io.ReadAll(postResp.Body)
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusOK || !strings.Contains(string(postBody), "Account created from invitation") || postResp.Request.URL.Path != "/login" {
		t.Fatalf("accept invitation = %d path=%s %.300s", postResp.StatusCode, postResp.Request.URL.Path, postBody)
	}
	user, err := a.store.GetUserByUsername(ctx, "invitee")
	if err != nil || user.Role != RoleUser {
		t.Fatalf("invited user = %+v err=%v", user, err)
	}
	effective, _ := a.store.ListEffectiveUserGrants(ctx, user.ID)
	foundDirect := false
	for _, g := range effective {
		if g.Scope == "machine" && g.Value == m2.ID {
			foundDirect = true
		}
	}
	if !foundDirect || len(effective) < 1 {
		t.Fatalf("invited user effective grants = %+v", effective)
	}
	members, _ := a.store.TeamMemberIDs(ctx, team.ID)
	if len(members) != 1 || members[0] != user.ID {
		t.Fatalf("invited team membership = %v", members)
	}
	// Accepted invitation records status and cannot be reused.
	invs, _ = a.store.ListInvitations(ctx)
	if invs[0].AcceptedAt == nil || invs[0].AcceptedBy != user.ID {
		t.Fatalf("accepted invitation = %+v", invs[0])
	}
	resp, body = clientGet(t, anon, inviteURL)
	if resp.StatusCode != http.StatusGone || !strings.Contains(string(body), "already used or revoked") {
		t.Fatalf("reused invite = %d %.200s", resp.StatusCode, body)
	}
	// The invited user sees the direct machine plus the machine from their team's Office group.
	userClient := newBrowserClient(t)
	loginTestClient(t, a, userClient, "invitee", "invite-password")
	resp, body = clientGet(t, userClient, a.url("/machines"))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Invite NAS") || !strings.Contains(string(body), "Other NAS") {
		t.Fatalf("invited user machines page = %d", resp.StatusCode)
	}
	// Invitation management stays admin-only.
	resp, _ = clientGet(t, userClient, a.url("/users"))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("invited user /users = %d", resp.StatusCode)
	}

	// Revoke a second invite and expire a third.
	resp, page = a.postForm("/invitations", map[string][]string{"email": {"second@example.com"}, "role": {"user"}, "expiry_hours": {"24"}}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second invite = %d", resp.StatusCode)
	}
	m = inviteURLPattern.FindSubmatch(page)
	if m == nil {
		t.Fatal("second invite link missing")
	}
	secondURL := string(m[1])
	invs, _ = a.store.ListInvitations(ctx)
	var second Invitation
	for _, inv := range invs {
		if inv.Email == "second@example.com" {
			second = inv
		}
	}
	if second.ID == 0 {
		t.Fatal("second invitation not stored")
	}
	resp, page = a.postForm("/invitations/"+itoa(second.ID)+"/revoke", nil, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Invitation revoked") || !strings.Contains(string(page), "Revoked") {
		t.Fatalf("revoke invite = %d %.200s", resp.StatusCode, page)
	}
	resp, body = clientGet(t, anon, secondURL)
	if resp.StatusCode != http.StatusGone || !strings.Contains(string(body), "already used or revoked") {
		t.Fatalf("revoked invite = %d %.200s", resp.StatusCode, body)
	}
	rawExpired := "dti_expired-invite-token"
	expiredNow := time.Now().UTC()
	if _, err := a.store.CreateInvitation(ctx, Invitation{
		Email: "expired@example.com", Role: RoleUser, TokenPrefix: tokenPrefix(rawExpired), ExpiresAt: expiredNow.Add(-time.Hour),
	}, sha256Hex(rawExpired), expiredNow.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	resp, body = clientGet(t, anon, a.url("/invite/"+rawExpired))
	if resp.StatusCode != http.StatusGone || !strings.Contains(string(body), "expired") {
		t.Fatalf("expired invite = %d %.200s", resp.StatusCode, body)
	}
}
