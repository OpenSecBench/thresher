package core

import (
	"context"
	"time"
)

type Registry interface {
	GetFileHash(ctx context.Context, target, path string) string
	SetFileHash(ctx context.Context, target, path, hash string) error
	GetLastRun(ctx context.Context, target, module, ref string) (time.Time, error)
	SetLastRun(ctx context.Context, target, module, ref string, at time.Time) error
	HasChanged(ctx context.Context, target Target, patterns []string) (bool, []string, error)
}
