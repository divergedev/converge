package janitor

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/divergedev/converge/pkg/activities"
	"github.com/divergedev/converge/pkg/auth"
	"github.com/divergedev/converge/pkg/index"
)

// NewRunIndexActiveChecker returns a predicate suitable for janitor sweepers that treats
// active and PAUSED runs in idx as non-orphan (never swept).
func NewRunIndexActiveChecker(idx index.RunIndex) func(ctx context.Context, runID string) (bool, error) {
	if idx == nil {
		return nil
	}
	return func(ctx context.Context, runID string) (bool, error) {
		id := strings.TrimSpace(runID)
		if id == "" {
			return false, nil
		}
		rec, err := idx.GetRun(ctx, auth.ReadScope{GlobalRead: true}, "converge-task-"+id)
		if err != nil {
			if errors.Is(err, index.ErrNotFound) {
				rec, err = idx.GetRun(ctx, auth.ReadScope{GlobalRead: true}, id)
				if err != nil {
					if errors.Is(err, index.ErrNotFound) {
						return false, nil
					}
					return false, err
				}
			} else {
				return false, err
			}
		}
		switch strings.ToUpper(strings.TrimSpace(rec.State)) {
		case "MERGED", "CANCELLED", "FAILED", "COMPLETED", "DONE", "ABORTED":
			return false, nil
		default:
			return true, nil
		}
	}
}

// SweepFunc executes one custom cleanup pass.
type SweepFunc func(ctx context.Context, req activities.JanitorSweepRequest) (activities.JanitorSweepResult, error)

// CompositeSweeper implements activities.JanitorSweeper by cleaning expired local artifact
// directories directly and delegating sandbox/VCS/digest sweeps to pluggable callbacks.
type CompositeSweeper struct {
	StorageRootDir     string
	Now                func() time.Time
	IsRunActive        func(ctx context.Context, runID string) (bool, error)
	DraftsFn           SweepFunc
	SandboxesFn        SweepFunc
	AbandonedChangesFn SweepFunc
	ResolvedDigestsFn  SweepFunc
	HealthAuditFn      SweepFunc
	StalePreviewsFn    SweepFunc
}

// SweepOrphanDrafts delegates to DraftsFn when configured (e.g. S3/GCS storage),
// or otherwise removes local tarball and artifact run directories older than req.MaxAge.
func (s *CompositeSweeper) SweepOrphanDrafts(ctx context.Context, req activities.JanitorSweepRequest) (activities.JanitorSweepResult, error) {
	if s.DraftsFn != nil {
		return s.DraftsFn(ctx, req)
	}
	if strings.TrimSpace(s.StorageRootDir) == "" || req.MaxAge <= 0 {
		return activities.JanitorSweepResult{}, nil
	}
	nowFn := s.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	cutoff := nowFn().Add(-req.MaxAge)

	var out activities.JanitorSweepResult
	for _, bucket := range []string{"tarballs", "artifacts"} {
		bucketDir := filepath.Join(s.StorageRootDir, bucket)
		entries, err := os.ReadDir(bucketDir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return out, err
		}
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return out, err
			}
			if !entry.IsDir() {
				continue
			}
			out.Scanned++
			runDir := filepath.Join(bucketDir, entry.Name())
			latestMod, err := latestModTime(runDir)
			if err != nil {
				return out, err
			}
			if !latestMod.Before(cutoff) {
				out.Skipped++
				continue
			}
			if s.IsRunActive != nil {
				active, activeErr := s.IsRunActive(ctx, entry.Name())
				if activeErr != nil || active {
					out.Skipped++
					continue
				}
			}
			out.Cleaned++
			out.Targets = append(out.Targets, bucket+"/"+entry.Name())
			if !req.DryRun {
				if err := os.RemoveAll(runDir); err != nil {
					return out, err
				}
			}
		}
	}
	return out, nil
}

// SweepOrphanSandboxes delegates to SandboxesFn when configured.
func (s *CompositeSweeper) SweepOrphanSandboxes(ctx context.Context, req activities.JanitorSweepRequest) (activities.JanitorSweepResult, error) {
	return runOptionalSweep(ctx, req, s.SandboxesFn)
}

// SweepAbandonedChanges delegates to AbandonedChangesFn when configured.
func (s *CompositeSweeper) SweepAbandonedChanges(ctx context.Context, req activities.JanitorSweepRequest) (activities.JanitorSweepResult, error) {
	return runOptionalSweep(ctx, req, s.AbandonedChangesFn)
}

// SweepResolvedDigests delegates to ResolvedDigestsFn when configured.
func (s *CompositeSweeper) SweepResolvedDigests(ctx context.Context, req activities.JanitorSweepRequest) (activities.JanitorSweepResult, error) {
	return runOptionalSweep(ctx, req, s.ResolvedDigestsFn)
}

// AuditHealth delegates to HealthAuditFn when configured.
func (s *CompositeSweeper) AuditHealth(ctx context.Context, req activities.JanitorSweepRequest) (activities.JanitorSweepResult, error) {
	return runOptionalSweep(ctx, req, s.HealthAuditFn)
}

// SweepStalePreviews delegates to StalePreviewsFn when configured.
func (s *CompositeSweeper) SweepStalePreviews(ctx context.Context, req activities.JanitorSweepRequest) (activities.JanitorSweepResult, error) {
	return runOptionalSweep(ctx, req, s.StalePreviewsFn)
}

func runOptionalSweep(ctx context.Context, req activities.JanitorSweepRequest, fn SweepFunc) (activities.JanitorSweepResult, error) {
	if fn == nil {
		return activities.JanitorSweepResult{}, nil
	}
	return fn(ctx, req)
}

func latestModTime(dir string) (time.Time, error) {
	var latest time.Time
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.ModTime().After(latest) {
			latest = info.ModTime()
		}
		return nil
	})
	return latest, err
}
