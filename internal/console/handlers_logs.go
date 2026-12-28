package console

import (
	"fmt"
	"net/http"
	"strings"
)

func logLevelClass(level string) string {
	switch level {
	case "error":
		return "failed"
	case "warning":
		return "warning"
	default:
		return "info"
	}
}

func (s *Server) filteredLogs(r *http.Request) []logEntryView {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	level := strings.TrimSpace(r.URL.Query().Get("level"))
	var out []logEntryView
	if s.logBuffer == nil {
		return out
	}
	for _, e := range s.logBuffer.Entries() {
		if level != "" && e.Level != level {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(e.Message), q) && !strings.Contains(strings.ToLower(e.Attrs), q) {
			continue
		}
		out = append(out, logEntryView{LogEntry: e, LevelClass: logLevelClass(e.Level)})
		if len(out) >= 500 {
			break
		}
	}
	return out
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	page := logsPage{
		basePage: s.newBasePage(r, "Application Logs", "logs", false),
		Query:    cleanField(r.URL.Query().Get("q"), 200),
		Level:    r.URL.Query().Get("level"),
	}
	if page.Level != "info" && page.Level != "warning" && page.Level != "error" && page.Level != "debug" {
		page.Level = ""
	}
	page.Entries = s.filteredLogs(r)
	values := map[string]string{}
	if page.Query != "" {
		values["q"] = page.Query
	}
	if page.Level != "" {
		values["level"] = page.Level
	}
	base := s.cfg.ExternalBase(r)
	page.ExportCSV = base + "/export/logs.csv" + filterQuery(values)
	page.ExportJSON = base + "/export/logs.json" + filterQuery(values)
	s.render(w, r, "logs.html", page)
}

func (s *Server) handleExportLogs(w http.ResponseWriter, r *http.Request) {
	format := "csv"
	if strings.HasSuffix(r.URL.Path, ".json") {
		format = "json"
	}
	entries := s.filteredLogs(r)
	items := make([]map[string]any, 0, len(entries))
	for _, e := range entries {
		items = append(items, map[string]any{
			"time": e.Time.UTC().Format("2006-01-02T15:04:05.000000000Z"), "level": e.Level,
			"message": e.Message, "attrs": e.Attrs,
		})
	}
	headers := []string{"time", "level", "message", "attrs"}
	rows := make([][]string, 0, len(items))
	for _, item := range items {
		rows = append(rows, []string{fmt.Sprint(item["time"]), fmt.Sprint(item["level"]), fmt.Sprint(item["message"]), fmt.Sprint(item["attrs"])})
	}
	writeExport(w, format, "dupliconsole-logs."+format, headers, rows, items)
}
