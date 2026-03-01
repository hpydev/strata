# Taskfile Build System Design

## Problem

No build automation exists. `go run ./worker` uses Go's cache and ran stale code, causing a debugging session. Building, testing, versioning, and publishing are all manual. Two Go binaries, a React app, and infrastructure tooling need coordinated but independent build/version/publish workflows.

## Components in Scope

| Component | Type | Path | Publish Target |
|-----------|------|------|----------------|
| strata-worker | Go binary | `worker/` | Docker (GHCR) + GitHub Release |
| strata-review | Go binary | `cmd/strata-review/` | Docker (GHCR) + GitHub Release |
| gowno | React/Vite app | `gowno/` | Docker (GHCR) |

## Versioning

**Per-component semantic versions via git tags.** Tags use component prefixes:

```
strata-worker/v0.1.0
strata-review/v0.1.0
gowno/v0.1.0
```

Git tags are the single source of truth. No VERSION files. The Taskfile reads the latest tag per component and injects the version into binaries via `-ldflags`.

Each Go binary gets a `version.go` with build-time vars:

```go
var (
    Version   = "dev"
    GitCommit = "unknown"
    BuildDate = "unknown"
)
```

A `--version` flag prints: `strata-worker v0.1.0 (abc1234, 2026-02-28)`

## Taskfile Commands

### Development

```
task worker:build          # go build -ldflags → dist/strata-worker
task review:build          # go build -ldflags → dist/strata-review
task gowno:build           # npm run build (in gowno/)
task build                 # build all
```

All builds output to `dist/` (gitignored). No `go run` — always explicit `go build` to avoid caching issues.

### Testing

```
task worker:test           # go test ./worker/...
task review:test           # go test ./cmd/strata-review/...
task gowno:test            # npm test (in gowno/)
task test                  # run all tests
task lint                  # golangci-lint run + npm run lint
```

### Versioning

```
task worker:bump:patch     # v0.1.0 → v0.1.1
task worker:bump:minor     # v0.1.1 → v0.2.0
task worker:bump:major     # v0.2.0 → v1.0.0
task review:bump:{patch,minor,major}   # same
task gowno:bump:{patch,minor,major}    # same
task version               # show all component versions
```

Bump tasks create an annotated git tag and print the new version. They do NOT auto-push — the user pushes tags when ready.

### Docker

```
task worker:docker         # docker build → ghcr.io/alan/strata-worker:<version>
task review:docker         # docker build → ghcr.io/alan/strata-review:<version>
task gowno:docker          # docker build → ghcr.io/alan/gowno:<version>
```

### Publish

```
task worker:publish        # docker push + gh release create (Go binary attached)
task review:publish        # docker push + gh release create (Go binary attached)
task gowno:publish         # docker push
```

### Infrastructure

```
task infra:up              # docker compose up -d
task infra:down            # docker compose down
task infra:logs            # docker compose logs -f
```

## Docker Images

### strata-worker

Heavy image — the worker shells out to Packer, Ansible, Syft, and Grype during AMI builds.

```dockerfile
FROM golang:1.24 AS build
# build Go binary with ldflags

FROM debian:bookworm-slim
# Install: packer, ansible (pip), syft, grype, aws-cli
COPY --from=build /app/dist/strata-worker /usr/local/bin/strata-worker
ENTRYPOINT ["strata-worker"]
```

### strata-review

Minimal image — only needs network access (Temporal + S3).

```dockerfile
FROM golang:1.24 AS build
# build Go binary with ldflags

FROM gcr.io/distroless/static-debian12
COPY --from=build /app/dist/strata-review /strata-review
ENTRYPOINT ["/strata-review"]
```

### gowno

Bun-based image — uses Bun for both the build step and serving static files via `Bun.serve()` with a small `serve.ts` entrypoint for SPA fallback and custom headers.

```dockerfile
FROM oven/bun:1 AS build
COPY gowno/ .
RUN bun install --frozen-lockfile && bun run build

FROM oven/bun:1-slim
COPY --from=build /app/dist dist
COPY --from=build /app/serve.ts .
EXPOSE 3000
CMD ["bun", "serve.ts"]
```

## New Files

```
strata/
├── Taskfile.yml                  # Main taskfile with all tasks
├── dist/                         # Build output (gitignored)
├── worker/version.go             # Build-time version vars
├── cmd/strata-review/version.go  # Build-time version vars
├── docker/
│   ├── worker.Dockerfile
│   ├── review.Dockerfile
│   └── gowno.Dockerfile
└── .gitignore                    # Add: dist/, strata-review binary
```

## Not in Scope

- GitHub Actions CI pipeline (separate follow-up)
- goreleaser (overkill for 2 binaries — `gh release create` + `docker push` is sufficient)
- Cross-compilation (build for host platform only; Docker handles Linux builds)
- Packer template versioning (no independent release cadence yet)
