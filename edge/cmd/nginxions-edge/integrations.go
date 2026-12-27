package main

import (
	"context"

	"nginxions/edge/internal/config"
	"nginxions/edge/internal/server"
	"nginxions/edge/internal/state"
)

// Optional integrations (CrowdSec, Suricata, ...) live under edge/integrations behind build tags and wire
// themselves through these hooks. A core build (no tags) leaves both nil and has no external dependencies.
var (
	integrationFlags func()
	integrationInit  func(ctx context.Context, srv *server.Server, cfg config.File, manager *state.Manager, networkPath, captureIfaces string, dryRun bool)
)
