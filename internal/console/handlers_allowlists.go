package console

import (
	"net/http"
	"net/netip"
	"strings"
	"time"
)

func parseAllowlist(raw string) ([]netip.Prefix, string, error) {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == ' ' || r == '\t' || r == ';'
	})
	var out []netip.Prefix
	seen := map[string]bool{}
	for _, item := range fields {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		var prefix netip.Prefix
		if strings.Contains(item, "/") {
			p, err := netip.ParsePrefix(item)
			if err != nil {
				return nil, "", err
			}
			prefix = p.Masked()
		} else {
			addr, err := netip.ParseAddr(item)
			if err != nil {
				return nil, "", err
			}
			addr = addr.Unmap()
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		key := prefix.String()
		if seen[key] {
			continue
		}
		if len(out) >= 1000 {
			return nil, "", errTooManyAllowlistEntries
		}
		seen[key] = true
		out = append(out, prefix)
	}
	values := make([]string, len(out))
	for i, p := range out {
		values[i] = p.String()
	}
	return out, strings.Join(values, ", "), nil
}

var errTooManyAllowlistEntries = allowlistError("too many allowlist entries")

type allowlistError string

func (e allowlistError) Error() string { return string(e) }

func allowlistContains(prefixes []netip.Prefix, ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func allowlistForPath(ctxPath, dashboard, api string) string {
	if strings.HasPrefix(ctxPath, "/api/") || strings.HasPrefix(ctxPath, "/remotecontrol/") || strings.HasPrefix(ctxPath, "/integrations/") {
		return api
	}
	return dashboard
}

func (s *Server) ipAllowed(r *http.Request) bool {
	dashboard, _, _ := s.store.GetSetting(r.Context(), "security.allowlist.dashboard")
	api, _, _ := s.store.GetSetting(r.Context(), "security.allowlist.api")
	raw := strings.TrimSpace(allowlistForPath(r.URL.Path, dashboard, api))
	if raw == "" {
		return true
	}
	prefixes, _, err := parseAllowlist(raw)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(clientLimitKey(r, s.cfg))
	if err != nil {
		return false
	}
	return allowlistContains(prefixes, ip)
}

func (s *Server) handleAllowlists(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	dashboardPrefixes, dashboardValue, err := parseAllowlist(r.PostForm.Get("dashboard_allowlist"))
	if err != nil {
		s.redirect(w, r, "/settings", map[string][]string{"err": {"allowlist_invalid"}})
		return
	}
	_, apiValue, err := parseAllowlist(r.PostForm.Get("api_allowlist"))
	if err != nil {
		s.redirect(w, r, "/settings", map[string][]string{"err": {"allowlist_invalid"}})
		return
	}
	if len(dashboardPrefixes) > 0 {
		ip, err := netip.ParseAddr(clientLimitKey(r, s.cfg))
		if err != nil || !allowlistContains(dashboardPrefixes, ip) {
			s.redirect(w, r, "/settings", map[string][]string{"err": {"allowlist_lockout"}})
			return
		}
	}
	if err := s.store.SetSetting(ctx, "security.allowlist.dashboard", dashboardValue); err != nil {
		s.pageLoadError(w, r, "save dashboard allowlist", err)
		return
	}
	if err := s.store.SetSetting(ctx, "security.allowlist.api", apiValue); err != nil {
		s.pageLoadError(w, r, "save api allowlist", err)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "security", "", "IP allowlists updated", time.Now().UTC())
	s.redirect(w, r, "/settings", map[string][]string{"ok": {"allowlist_saved"}})
}
