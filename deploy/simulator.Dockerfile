# The Go simulator as an image, for the PX4 SITL profile: it runs the radio
# channel (simulator radio) and the ground station (simulator gcs).
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY simulator/go.mod simulator/go.sum simulator/
RUN cd simulator && go mod download
COPY simulator/ simulator/
RUN cd simulator && CGO_ENABLED=0 GOWORK=off go build -trimpath -ldflags="-s -w" -o /out/simulator .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/simulator /usr/local/bin/simulator
USER nonroot
ENTRYPOINT ["/usr/local/bin/simulator"]
