# syntax=docker/dockerfile:1
# One image for every role (control / egress-proxy / worker / lab-app); the role is chosen by the
# command. Built without cgo, so the runtime image needs nothing but the binaries and CA roots.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/agentredteam ./cmd/agentredteam \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/labapp ./cmd/labapp

FROM alpine:3.25
RUN apk add --no-cache ca-certificates \
 && adduser -D -u 10001 agentredteam \
 && mkdir -p /data && chown agentredteam /data && chmod 700 /data
COPY --from=build /out/agentredteam /out/labapp /usr/local/bin/
USER agentredteam
WORKDIR /data
ENTRYPOINT ["agentredteam"]
