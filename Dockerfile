FROM golang:1.27.5-alpine AS build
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
