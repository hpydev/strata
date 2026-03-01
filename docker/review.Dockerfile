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
