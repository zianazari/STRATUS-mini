# Build context: the repository root (the image needs rules and config too).
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY sensor/go.mod sensor/go.sum sensor/
RUN cd sensor && go mod download
COPY sensor/ sensor/
RUN cd sensor && CGO_ENABLED=0 GOWORK=off go build -trimpath -ldflags="-s -w" -o /out/sensor ./cmd/sensor \
 && CGO_ENABLED=0 GOWORK=off go build -trimpath -ldflags="-s -w" -o /out/mispctl ./cmd/mispctl \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=build /out/sensor /out/mispctl /usr/local/bin/
COPY detections/ detections/
COPY config/ config/
# Owned by the nonroot user, so a fresh named volume mounted here is writable.
COPY --from=build --chown=65532:65532 /out/data /data
USER nonroot
EXPOSE 14550/udp 8080
ENTRYPOINT ["/usr/local/bin/sensor"]
