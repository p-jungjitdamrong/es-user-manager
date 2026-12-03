.PHONY: run test build docker
run:    ; go run ./cmd/esum -config config.yaml
test:   ; go vet ./... && go test ./...
build:  ; CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/esum ./cmd/esum
docker: ; docker build -t es-user-manager:latest .
