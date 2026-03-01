# Taskfile Build System Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Add a Taskfile-based build/test/version/publish system for strata-worker, strata-review, and gowno with per-component semver via git tags, Docker images on GHCR, and GitHub Releases.

**Architecture:** Single root `Taskfile.yml` with all tasks (no included sub-taskfiles — the project is small enough). Git tags with component prefixes (`strata-worker/v0.1.0`) are the version source of truth. Go binaries get version injection via `-ldflags`. Docker images use multi-stage builds. A small `scripts/bump-version.sh` handles semver arithmetic.

**Tech Stack:** go-task v3.48+, Docker multi-stage builds, `gh` CLI for releases, Bun for gowno serving

**Design doc:** `docs/plans/2026-02-28-taskfile-build-system-design.md`

---

### Task 1: Update .gitignore and clean tracked binary

The `strata-review` binary (40MB) is currently tracked in git. Add `dist/` and remove the tracked binary.

**Files:**
- Modify: `.gitignore`
- Delete from git: `strata-review` (binary at repo root)

**Step 1: Update .gitignore**

Add to `.gitignore`:
```
# Build output
/dist/
/strata-review
```

**Step 2: Remove tracked binary from git**

Run: `git rm --cached strata-review`

**Step 3: Commit**

```bash
git add .gitignore
git commit -m "chore: gitignore dist/ and remove tracked strata-review binary"
```

---

### Task 2: Add version.go to worker

**Files:**
- Create: `worker/version.go`
- Modify: `worker/main.go:45` (add --version flag handling)

**Step 1: Create version.go**

```go
package main

// Set via -ldflags at build time.
var (
	Version   = "dev"
	GitCommit = "unknown"
	BuildDate = "unknown"
)
```

**Step 2: Add --version flag to worker/main.go**

Insert after `func main() {` (line 14), before `loadEnvFile`:

```go
	for _, arg := range os.Args[1:] {
		if arg == "--version" || arg == "-version" {
			fmt.Printf("strata-worker %s (%s, %s)\n", Version, GitCommit, BuildDate)
			os.Exit(0)
		}
	}
```

Add `"fmt"` to the imports.

**Step 3: Verify it builds and prints dev version**

Run: `go build -o /tmp/strata-worker ./worker/ && /tmp/strata-worker --version`
Expected: `strata-worker dev (unknown, unknown)`

**Step 4: Commit**

```bash
git add worker/version.go worker/main.go
git commit -m "feat(worker): add version.go with --version flag"
```

---

### Task 3: Add version.go to strata-review

**Files:**
- Create: `cmd/strata-review/version.go`
- Modify: `cmd/strata-review/main.go` (add --version flag handling)

**Step 1: Create version.go**

```go
package main

// Set via -ldflags at build time.
var (
	Version   = "dev"
	GitCommit = "unknown"
	BuildDate = "unknown"
)
```

**Step 2: Add --version flag to cmd/strata-review/main.go**

Insert at the top of `func main()` (line 22), before the `--debug` flag loop:

```go
	for _, arg := range os.Args[1:] {
		if arg == "--version" || arg == "-version" {
			fmt.Printf("strata-review %s (%s, %s)\n", Version, GitCommit, BuildDate)
			os.Exit(0)
		}
	}
```

Note: `fmt` and `os` are already imported.

**Step 3: Verify it builds and prints dev version**

Run: `go build -o /tmp/strata-review ./cmd/strata-review/ && /tmp/strata-review --version`
Expected: `strata-review dev (unknown, unknown)`

**Step 4: Commit**

```bash
git add cmd/strata-review/version.go cmd/strata-review/main.go
git commit -m "feat(review): add version.go with --version flag"
```

---

### Task 4: Create bump-version.sh helper

The Taskfile needs a way to compute next semver from a git tag. A small shell script handles the arithmetic.

**Files:**
- Create: `scripts/bump-version.sh`

**Step 1: Write the script**

```bash
#!/usr/bin/env bash
# Usage: bump-version.sh <component> <patch|minor|major>
# Reads latest git tag for component, bumps the specified part, prints new version.
# If no tag exists, starts at v0.1.0.
set -euo pipefail

COMPONENT="$1"
BUMP_TYPE="$2"

# Get latest tag for this component.
LATEST=$(git tag -l "${COMPONENT}/v*" --sort=-v:refname | head -n1)

if [ -z "$LATEST" ]; then
  echo "v0.1.0"
  exit 0
fi

# Strip prefix: "strata-worker/v1.2.3" → "1.2.3"
VERSION="${LATEST#${COMPONENT}/v}"

IFS='.' read -r MAJOR MINOR PATCH <<< "$VERSION"

case "$BUMP_TYPE" in
  patch) PATCH=$((PATCH + 1)) ;;
  minor) MINOR=$((MINOR + 1)); PATCH=0 ;;
  major) MAJOR=$((MAJOR + 1)); MINOR=0; PATCH=0 ;;
  *) echo "Usage: $0 <component> <patch|minor|major>" >&2; exit 1 ;;
esac

echo "v${MAJOR}.${MINOR}.${PATCH}"
```

**Step 2: Make it executable**

Run: `chmod +x scripts/bump-version.sh`

**Step 3: Test it with no tags**

Run: `./scripts/bump-version.sh strata-worker patch`
Expected: `v0.1.0`

**Step 4: Commit**

```bash
git add scripts/bump-version.sh
git commit -m "feat: add bump-version.sh helper for semver arithmetic"
```

---

### Task 5: Create Taskfile.yml — build + test + infra tasks

The core Taskfile with build, test, lint, and infrastructure tasks.

**Files:**
- Create: `Taskfile.yml`

**Step 1: Write Taskfile.yml**

```yaml
version: '3'

vars:
  GIT_COMMIT:
    sh: git log -n 1 --format=%h
  BUILD_DATE:
    sh: date -u +%Y-%m-%d
  WORKER_VERSION:
    sh: git tag -l 'strata-worker/v*' --sort=-v:refname | head -n1 | sed 's|strata-worker/||' || echo dev
  REVIEW_VERSION:
    sh: git tag -l 'strata-review/v*' --sort=-v:refname | head -n1 | sed 's|strata-review/||' || echo dev
  GOWNO_VERSION:
    sh: git tag -l 'gowno/v*' --sort=-v:refname | head -n1 | sed 's|gowno/||' || echo dev
  DOCKER_REGISTRY: ghcr.io/alan

tasks:
  # ─── Convenience ──────────────────────────────────────────────
  default:
    desc: Build all components
    cmds:
      - task: build

  build:
    desc: Build all components
    deps: [worker:build, review:build, gowno:build]

  test:
    desc: Run all tests
    deps: [worker:test, review:test, gowno:test]

  lint:
    desc: Lint all code
    deps: [go:lint, gowno:lint]

  version:
    desc: Show all component versions
    cmds:
      - 'echo "strata-worker: {{.WORKER_VERSION}} ({{.GIT_COMMIT}})"'
      - 'echo "strata-review: {{.REVIEW_VERSION}} ({{.GIT_COMMIT}})"'
      - 'echo "gowno:         {{.GOWNO_VERSION}} ({{.GIT_COMMIT}})"'
    silent: true

  # ─── Worker ───────────────────────────────────────────────────
  worker:build:
    desc: Build strata-worker binary
    cmds:
      - >-
        go build
        -ldflags "-X main.Version={{.WORKER_VERSION}} -X main.GitCommit={{.GIT_COMMIT}} -X main.BuildDate={{.BUILD_DATE}}"
        -o dist/strata-worker ./worker/
    sources: [worker/**/*.go, go.mod, go.sum]
    generates: [dist/strata-worker]

  worker:test:
    desc: Run worker tests
    cmds:
      - go test ./worker/... -v -race

  worker:run:
    desc: Build and run worker locally
    deps: [worker:build]
    cmds:
      - ./dist/strata-worker

  # ─── Review CLI ───────────────────────────────────────────────
  review:build:
    desc: Build strata-review binary
    cmds:
      - >-
        go build
        -ldflags "-X main.Version={{.REVIEW_VERSION}} -X main.GitCommit={{.GIT_COMMIT}} -X main.BuildDate={{.BUILD_DATE}}"
        -o dist/strata-review ./cmd/strata-review/
    sources: [cmd/strata-review/**/*.go, go.mod, go.sum]
    generates: [dist/strata-review]

  review:test:
    desc: Run strata-review tests
    cmds:
      - go test ./cmd/strata-review/... -v -race

  review:run:
    desc: Build and run strata-review locally
    deps: [review:build]
    cmds:
      - ./dist/strata-review {{.CLI_ARGS}}

  # ─── Go Lint ──────────────────────────────────────────────────
  go:lint:
    desc: Lint Go code
    cmds:
      - golangci-lint run ./...

  # ─── Gowno (React/Vite) ──────────────────────────────────────
  gowno:build:
    desc: Build gowno React app
    dir: gowno
    cmds:
      - npm run build
    sources: [gowno/src/**/*', gowno/package.json]
    generates: [gowno/dist/**/*]

  gowno:test:
    desc: Run gowno tests
    dir: gowno
    cmds:
      - npm test

  gowno:lint:
    desc: Lint gowno code
    dir: gowno
    cmds:
      - npm run lint

  gowno:dev:
    desc: Run gowno dev server
    dir: gowno
    cmds:
      - npm run dev

  # ─── Versioning ───────────────────────────────────────────────
  worker:bump:patch:
    desc: Bump strata-worker patch version
    cmds:
      - task: _bump
        vars: { COMPONENT: strata-worker, BUMP: patch }

  worker:bump:minor:
    desc: Bump strata-worker minor version
    cmds:
      - task: _bump
        vars: { COMPONENT: strata-worker, BUMP: minor }

  worker:bump:major:
    desc: Bump strata-worker major version
    cmds:
      - task: _bump
        vars: { COMPONENT: strata-worker, BUMP: major }

  review:bump:patch:
    desc: Bump strata-review patch version
    cmds:
      - task: _bump
        vars: { COMPONENT: strata-review, BUMP: patch }

  review:bump:minor:
    desc: Bump strata-review minor version
    cmds:
      - task: _bump
        vars: { COMPONENT: strata-review, BUMP: minor }

  review:bump:major:
    desc: Bump strata-review major version
    cmds:
      - task: _bump
        vars: { COMPONENT: strata-review, BUMP: major }

  gowno:bump:patch:
    desc: Bump gowno patch version
    cmds:
      - task: _bump
        vars: { COMPONENT: gowno, BUMP: patch }

  gowno:bump:minor:
    desc: Bump gowno minor version
    cmds:
      - task: _bump
        vars: { COMPONENT: gowno, BUMP: minor }

  gowno:bump:major:
    desc: Bump gowno major version
    cmds:
      - task: _bump
        vars: { COMPONENT: gowno, BUMP: major }

  _bump:
    internal: true
    vars:
      NEXT_VERSION:
        sh: ./scripts/bump-version.sh {{.COMPONENT}} {{.BUMP}}
    preconditions:
      - sh: git diff --quiet
        msg: "Working directory not clean. Commit changes first."
    cmds:
      - git tag -a "{{.COMPONENT}}/{{.NEXT_VERSION}}" -m "{{.COMPONENT}} {{.NEXT_VERSION}}"
      - 'echo "Tagged {{.COMPONENT}}/{{.NEXT_VERSION}}"'
      - 'echo "Run: git push origin {{.COMPONENT}}/{{.NEXT_VERSION}}"'

  # ─── Docker ───────────────────────────────────────────────────
  worker:docker:
    desc: Build strata-worker Docker image
    cmds:
      - >-
        docker build
        -f docker/worker.Dockerfile
        -t {{.DOCKER_REGISTRY}}/strata-worker:{{.WORKER_VERSION}}
        -t {{.DOCKER_REGISTRY}}/strata-worker:latest
        .

  review:docker:
    desc: Build strata-review Docker image
    cmds:
      - >-
        docker build
        -f docker/review.Dockerfile
        -t {{.DOCKER_REGISTRY}}/strata-review:{{.REVIEW_VERSION}}
        -t {{.DOCKER_REGISTRY}}/strata-review:latest
        .

  gowno:docker:
    desc: Build gowno Docker image
    cmds:
      - >-
        docker build
        -f docker/gowno.Dockerfile
        -t {{.DOCKER_REGISTRY}}/gowno:{{.GOWNO_VERSION}}
        -t {{.DOCKER_REGISTRY}}/gowno:latest
        .

  # ─── Publish ──────────────────────────────────────────────────
  worker:publish:
    desc: Publish strata-worker (Docker push + GitHub release)
    deps: [worker:docker]
    cmds:
      - docker push {{.DOCKER_REGISTRY}}/strata-worker:{{.WORKER_VERSION}}
      - docker push {{.DOCKER_REGISTRY}}/strata-worker:latest
      - task: _gh-release
        vars: { COMPONENT: strata-worker, VERSION: "{{.WORKER_VERSION}}", BINARY: dist/strata-worker }

  review:publish:
    desc: Publish strata-review (Docker push + GitHub release)
    deps: [review:docker]
    cmds:
      - docker push {{.DOCKER_REGISTRY}}/strata-review:{{.REVIEW_VERSION}}
      - docker push {{.DOCKER_REGISTRY}}/strata-review:latest
      - task: _gh-release
        vars: { COMPONENT: strata-review, VERSION: "{{.REVIEW_VERSION}}", BINARY: dist/strata-review }

  gowno:publish:
    desc: Publish gowno Docker image
    deps: [gowno:docker]
    cmds:
      - docker push {{.DOCKER_REGISTRY}}/gowno:{{.GOWNO_VERSION}}
      - docker push {{.DOCKER_REGISTRY}}/gowno:latest

  _gh-release:
    internal: true
    cmds:
      - >-
        gh release create "{{.COMPONENT}}/{{.VERSION}}"
        {{.BINARY}}
        --title "{{.COMPONENT}} {{.VERSION}}"
        --generate-notes
        --notes-tag "{{.COMPONENT}}/{{.VERSION}}"

  # ─── Infrastructure ──────────────────────────────────────────
  infra:up:
    desc: Start Temporal + PostgreSQL + Trino stack
    cmds:
      - docker compose up -d

  infra:down:
    desc: Stop infrastructure stack
    cmds:
      - docker compose down

  infra:logs:
    desc: Tail infrastructure logs
    cmds:
      - docker compose logs -f {{.CLI_ARGS}}

  # ─── Clean ────────────────────────────────────────────────────
  clean:
    desc: Remove build artifacts
    cmds:
      - rm -rf dist/
```

**Step 2: Verify basic tasks work**

Run: `mkdir -p dist && task version`
Expected: Shows all three component versions (all "dev" or empty since no tags exist).

Run: `task worker:build`
Expected: Builds `dist/strata-worker`.

Run: `./dist/strata-worker --version`
Expected: `strata-worker dev (<commit>, <date>)` (uses dev because no git tag yet).

Run: `task review:build && ./dist/strata-review --version`
Expected: `strata-review dev (<commit>, <date>)`

Run: `task worker:test`
Expected: Worker tests pass.

Run: `task review:test`
Expected: Review tests pass.

**Step 3: Commit**

```bash
git add Taskfile.yml
git commit -m "feat: add Taskfile.yml with build, test, version, docker, and publish tasks"
```

---

### Task 6: Create initial version tags

Seed the first version tags so the version system works end-to-end.

**Step 1: Create v0.1.0 tags for all components**

```bash
git tag -a "strata-worker/v0.1.0" -m "strata-worker v0.1.0"
git tag -a "strata-review/v0.1.0" -m "strata-review v0.1.0"
git tag -a "gowno/v0.1.0" -m "gowno v0.1.0"
```

**Step 2: Verify versions appear**

Run: `task version`
Expected:
```
strata-worker: v0.1.0 (<commit>)
strata-review: v0.1.0 (<commit>)
gowno:         v0.1.0 (<commit>)
```

**Step 3: Verify bump works**

Run: `task worker:bump:patch`
Expected: `Tagged strata-worker/v0.1.1`

Run: `task version`
Expected: `strata-worker: v0.1.1 (<commit>)`

Run: `task worker:build && ./dist/strata-worker --version`
Expected: `strata-worker v0.1.1 (<commit>, <date>)`

---

### Task 7: Create worker.Dockerfile

**Files:**
- Create: `docker/worker.Dockerfile`

**Step 1: Write the Dockerfile**

```dockerfile
FROM golang:1.24-bookworm AS build
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG GIT_COMMIT=unknown
ARG BUILD_DATE=unknown
RUN CGO_ENABLED=0 go build \
    -ldflags "-X main.Version=${VERSION} -X main.GitCommit=${GIT_COMMIT} -X main.BuildDate=${BUILD_DATE}" \
    -o dist/strata-worker ./worker/

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl unzip python3 python3-pip python3-venv ca-certificates gnupg lsb-release \
    && rm -rf /var/lib/apt/lists/*

# Packer
RUN curl -fsSL https://releases.hashicorp.com/packer/1.12.0/packer_1.12.0_linux_amd64.zip -o /tmp/packer.zip \
    && unzip /tmp/packer.zip -d /usr/local/bin/ && rm /tmp/packer.zip

# Ansible
RUN python3 -m venv /opt/ansible && /opt/ansible/bin/pip install ansible
ENV PATH="/opt/ansible/bin:${PATH}"

# Syft
RUN curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin

# Grype
RUN curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin

# AWS CLI v2
RUN curl -fsSL "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" -o /tmp/awscli.zip \
    && unzip /tmp/awscli.zip -d /tmp && /tmp/aws/install && rm -rf /tmp/aws /tmp/awscli.zip

COPY --from=build /app/dist/strata-worker /usr/local/bin/strata-worker
COPY packer/ /app/packer/
COPY ansible/ /app/ansible/
COPY scripts/ /app/scripts/
COPY worker/exceptions.json /app/worker/exceptions.json
WORKDIR /app
ENTRYPOINT ["strata-worker"]
```

**Step 2: Verify Docker build**

Run: `task worker:docker`
Expected: Docker image builds successfully.

Run: `docker run --rm ghcr.io/alan/strata-worker:v0.1.1 --version`
Expected: Prints version info.

**Step 3: Commit**

```bash
git add docker/worker.Dockerfile
git commit -m "feat: add worker Dockerfile with Packer, Ansible, Syft, Grype"
```

---

### Task 8: Create review.Dockerfile

**Files:**
- Create: `docker/review.Dockerfile`

**Step 1: Write the Dockerfile**

```dockerfile
FROM golang:1.24-bookworm AS build
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG GIT_COMMIT=unknown
ARG BUILD_DATE=unknown
RUN CGO_ENABLED=0 go build \
    -ldflags "-X main.Version=${VERSION} -X main.GitCommit=${GIT_COMMIT} -X main.BuildDate=${BUILD_DATE}" \
    -o dist/strata-review ./cmd/strata-review/

FROM gcr.io/distroless/static-debian12
COPY --from=build /app/dist/strata-review /strata-review
ENTRYPOINT ["/strata-review"]
```

**Step 2: Verify Docker build**

Run: `task review:docker`
Expected: Docker image builds successfully.

**Step 3: Commit**

```bash
git add docker/review.Dockerfile
git commit -m "feat: add review Dockerfile (distroless)"
```

---

### Task 9: Create gowno.Dockerfile + serve.ts

**Files:**
- Create: `docker/gowno.Dockerfile`
- Create: `gowno/serve.ts`

**Step 1: Write serve.ts**

A small Bun static file server with SPA fallback:

```typescript
import { readFileSync, existsSync } from "fs";
import { join } from "path";

const DIST = "./dist";
const PORT = Number(process.env.PORT) || 3000;

Bun.serve({
  port: PORT,
  async fetch(req) {
    const url = new URL(req.url);
    let path = join(DIST, url.pathname);

    // Serve static file if it exists.
    if (existsSync(path) && !Bun.file(path).name?.endsWith("/")) {
      return new Response(Bun.file(path));
    }

    // SPA fallback: serve index.html for all routes.
    return new Response(Bun.file(join(DIST, "index.html")));
  },
});

console.log(`Serving on http://localhost:${PORT}`);
```

**Step 2: Write the Dockerfile**

```dockerfile
FROM oven/bun:1 AS build
WORKDIR /app
COPY gowno/package.json gowno/bun.lock* gowno/package-lock.json* ./
RUN bun install --frozen-lockfile 2>/dev/null || npm ci
COPY gowno/ .
RUN bun run build

FROM oven/bun:1-slim
WORKDIR /app
COPY --from=build /app/dist dist
COPY gowno/serve.ts .
EXPOSE 3000
CMD ["bun", "serve.ts"]
```

**Step 3: Verify Docker build**

Run: `task gowno:docker`
Expected: Docker image builds successfully.

**Step 4: Commit**

```bash
git add gowno/serve.ts docker/gowno.Dockerfile
git commit -m "feat: add gowno Dockerfile with Bun static server"
```

---

### Task 10: End-to-end verification

Verify the full workflow works: build, version, bump, Docker.

**Step 1: Clean and rebuild all**

Run: `task clean && task build`
Expected: All three components build into `dist/`.

**Step 2: Verify versions**

Run: `task version`
Run: `./dist/strata-worker --version`
Run: `./dist/strata-review --version`
Expected: All show correct versions.

**Step 3: Run all tests**

Run: `task test`
Expected: Worker tests, review tests, and gowno tests all pass.

**Step 4: Test bump workflow**

Run: `task review:bump:minor`
Expected: `Tagged strata-review/v0.2.0`

Run: `task review:build && ./dist/strata-review --version`
Expected: Shows `v0.2.0`.

**Step 5: List all tasks**

Run: `task --list`
Expected: All tasks listed with descriptions.
