# 1.27-alpine floats to the newest Go 1.27.x patch (security fixes).
# go.mod's "go 1.27.5" is the floor: an older image downloads that toolchain instead.
# Build with --pull (make docker does) or Docker keeps using a cached older image.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X github.com/p-jungjitdamrong/es-user-manager/internal/version.Version=${VERSION}" -o /out/esum ./cmd/esum

FROM gcr.io/distroless/static-debian12:nonroot
ARG VERSION=dev
LABEL org.opencontainers.image.version=${VERSION} org.opencontainers.image.source=https://github.com/p-jungjitdamrong/es-user-manager
COPY --from=build /out/esum /esum
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/esum", "-config", "/etc/esum/config.yaml"]
