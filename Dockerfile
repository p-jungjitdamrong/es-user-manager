FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/esum ./cmd/esum

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/esum /esum
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/esum", "-config", "/etc/esum/config.yaml"]
