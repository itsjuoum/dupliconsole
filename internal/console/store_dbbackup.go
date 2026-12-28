package console

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const pendingRestoreName = "dupliconsole.restore-pending.db"

// BackupSnapshot writes a consistent SQLite snapshot with VACUUM INTO and
// returns a temporary file path the caller must remove after serving it.
func (s *Store) BackupSnapshot(ctx context.Context) (string, error) {
	dir := filepath.Dir(s.path)
	f, err := os.CreateTemp(dir, "dupliconsole-backup-*.db")
	if err != nil {
		return "", err
	}
	path := f.Name()
	f.Close()
	if err := os.Remove(path); err != nil {
		return "", err
	}
	quoted := "'" + strings.ReplaceAll(path, "'", "''") + "'"
	if _, err := s.db.ExecContext(ctx, "VACUUM INTO "+quoted); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

// ValidateDatabaseFile checks that a candidate restore is a readable SQLite
// console database with the expected core tables.
func ValidateDatabaseFile(path string) error {
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro&_pragma=busy_timeout(2000)")
	if err != nil {
		return err
	}
	defer db.Close()
	var integrity string
	if err := db.QueryRow(`PRAGMA integrity_check`).Scan(&integrity); err != nil {
		return fmt.Errorf("integrity check failed: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(integrity), "ok") {
		return errors.New("database integrity check did not pass")
	}
	for _, table := range []string{"machines", "settings"} {
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&n); err != nil || n != 1 {
			return fmt.Errorf("database is missing required table %s", table)
		}
	}
	var users int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN ('users', 'admins')`).Scan(&users); err != nil || users == 0 {
		return errors.New("database has no console users table")
	}
	return nil
}

// ApplyPendingRestore swaps a staged restore file into place before the
// database is opened. Invalid staged files are set aside so the current
// database keeps starting.
func ApplyPendingRestore(dataDir string) error {
	pending := filepath.Join(dataDir, pendingRestoreName)
	if _, err := os.Stat(pending); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if err := ValidateDatabaseFile(pending); err != nil {
		_ = os.Rename(pending, pending+".invalid")
		return nil
	}
	dbPath := filepath.Join(dataDir, "dupliconsole.db")
	type swappedFile struct{ original, aside string }
	var swapped []swappedFile
	rollback := func() {
		for i := len(swapped) - 1; i >= 0; i-- {
			_ = os.Rename(swapped[i].aside, swapped[i].original)
		}
	}
	for _, original := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		if _, err := os.Stat(original); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			rollback()
			return err
		}
		f, err := os.CreateTemp(dataDir, filepath.Base(original)+".restore-old-*")
		if err != nil {
			rollback()
			return err
		}
		aside := f.Name()
		f.Close()
		_ = os.Remove(aside)
		if err := os.Rename(original, aside); err != nil {
			rollback()
			return err
		}
		swapped = append(swapped, swappedFile{original: original, aside: aside})
	}
	if err := os.Rename(pending, dbPath); err != nil {
		rollback()
		return err
	}
	if err := os.Chmod(dbPath, 0o600); err != nil {
		_ = os.Rename(dbPath, pending)
		rollback()
		return err
	}
	for _, item := range swapped {
		_ = os.Remove(item.aside)
	}
	return nil
}

func (s *Store) PendingRestore() bool {
	_, err := os.Stat(filepath.Join(filepath.Dir(s.path), pendingRestoreName))
	return err == nil
}
