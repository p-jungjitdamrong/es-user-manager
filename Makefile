VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/p-jungjitdamrong/es-user-manager/internal/version.Version=$(VERSION)

.PHONY: run test build docker integration vuln
run:    ; go run ./cmd/esum -config config.yaml
test:   ; go vet ./... && go test ./...
build:  ; CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/esum ./cmd/esum
vuln:   ; go run golang.org/x/vuln/cmd/govulncheck@latest ./...
docker: ; docker build --pull --build-arg VERSION=$(VERSION) -t es-user-manager:$(VERSION) .

# Real Elasticsearch: ES 9.6 and 8.15 (HTTPS) and 7.17 (HTTP, security on). Needs Docker.
IT_PW ?= It-Elastic-Pw-2026
integration:
	-docker rm -f esum-it9 esum-it8 esum-it7 >/dev/null 2>&1
	docker run -d --name esum-it9 -p 19203:9200 -e discovery.type=single-node -e ELASTIC_PASSWORD=$(IT_PW) -e ES_JAVA_OPTS="-Xms512m -Xmx512m" elasticsearch:9.6.0
	docker run -d --name esum-it8 -p 19201:9200 -e discovery.type=single-node -e ELASTIC_PASSWORD=$(IT_PW) -e ES_JAVA_OPTS="-Xms512m -Xmx512m" elasticsearch:8.15.3
	docker run -d --name esum-it7 -p 19202:9200 -e discovery.type=single-node -e xpack.security.enabled=true -e ELASTIC_PASSWORD=$(IT_PW) -e ES_JAVA_OPTS="-Xms512m -Xmx512m" elasticsearch:7.17.24
	until curl -sk -u elastic:$(IT_PW) https://localhost:19203/ >/dev/null && curl -sk -u elastic:$(IT_PW) https://localhost:19201/ >/dev/null && curl -s -u elastic:$(IT_PW) http://localhost:19202/ >/dev/null; do sleep 3; done
	docker cp esum-it9:/usr/share/elasticsearch/config/certs/http_ca.crt /tmp/esum-it9-ca.crt
	docker cp esum-it8:/usr/share/elasticsearch/config/certs/http_ca.crt /tmp/esum-it-ca.crt
	ES_URL=https://localhost:19203 ES_PASSWORD=$(IT_PW) ES_CA=/tmp/esum-it9-ca.crt go test -tags integration -count=1 -v ./internal/es/
	ES_URL=https://localhost:19201 ES_PASSWORD=$(IT_PW) ES_CA=/tmp/esum-it-ca.crt go test -tags integration -count=1 -v ./internal/es/
	ES_URL=http://localhost:19202 ES_PASSWORD=$(IT_PW) go test -tags integration -count=1 -v ./internal/es/
	docker rm -f esum-it9 esum-it8 esum-it7
