package console

import (
	"errors"
	"fmt"
	"net/http"
	"time"
)

func (s *Server) handleJobRunDelete(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	id := r.PathValue("id")
	run, err := s.store.GetRun(ctx, id)
	if errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/jobs", map[string][]string{"err": {"not_found"}})
		return
	}
	if err != nil {
		s.pageLoadError(w, r, "delete run", err)
		return
	}
	if err := s.store.DeleteRun(ctx, id); errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/jobs", map[string][]string{"err": {"not_found"}})
		return
	} else if err != nil {
		s.pageLoadError(w, r, "delete run", err)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "job", run.MachineID, fmt.Sprintf("Deleted console run history for %s", defaultString(run.BackupName, run.BackupID)), time.Now().UTC())
	s.broker.Publish()
	s.redirect(w, r, "/jobs", map[string][]string{"ok": {"job_run_deleted"}})
}

func (s *Server) handleMachineMerge(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	targetID := r.PathValue("id")
	sourceID := cleanField(r.PostForm.Get("source_id"), 200)
	if sourceID == "" || sourceID == targetID {
		s.redirect(w, r, "/machines/"+targetID+"#merge", map[string][]string{"err": {"bad_request"}})
		return
	}
	_, err := s.store.GetMachine(ctx, sourceID)
	if errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/machines/"+targetID+"#merge", map[string][]string{"err": {"not_found"}})
		return
	}
	if err != nil {
		s.pageLoadError(w, r, "merge machine source", err)
		return
	}
	target, err := s.store.GetMachine(ctx, targetID)
	if errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/machines", map[string][]string{"err": {"not_found"}})
		return
	}
	if err != nil {
		s.pageLoadError(w, r, "merge machine target", err)
		return
	}
	if err := s.store.MergeMachines(ctx, sourceID, targetID, time.Now().UTC()); err != nil {
		if errors.Is(err, ErrNotFound) {
			s.redirect(w, r, "/machines/"+targetID+"#merge", map[string][]string{"err": {"not_found"}})
			return
		}
		s.pageLoadError(w, r, "merge machines", err)
		return
	}
	s.hub.Drop(sourceID, "machine merged")
	s.broker.Publish()
	s.redirect(w, r, "/machines/"+target.ID+"#merge", map[string][]string{"ok": {"machine_merged"}})
}

func (s *Server) handleMachineJobDelete(w http.ResponseWriter, r *http.Request, _ Session) {
	ctx := r.Context()
	id := r.PathValue("id")
	backupID := cleanField(r.PostForm.Get("backup_id"), 200)
	back := "/machines/" + id + "#backup-jobs"
	if backupID == "" {
		s.redirect(w, r, back, map[string][]string{"err": {"bad_request"}})
		return
	}
	m, err := s.store.GetMachine(ctx, id)
	if errors.Is(err, ErrNotFound) {
		s.redirect(w, r, "/machines", map[string][]string{"err": {"not_found"}})
		return
	}
	if err != nil {
		s.pageLoadError(w, r, "delete job history", err)
		return
	}
	count, err := s.store.DeleteJobHistory(ctx, id, backupID)
	if err != nil {
		s.pageLoadError(w, r, "delete job history", err)
		return
	}
	_ = s.store.AddEvent(ctx, "info", "job", id, fmt.Sprintf("Deleted console backup job history for %s on %s (%d runs)", backupID, m.DisplayName(), count), time.Now().UTC())
	s.broker.Publish()
	s.redirect(w, r, back, map[string][]string{"ok": {"job_history_deleted"}})
}
