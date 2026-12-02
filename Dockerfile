# Single image for both roles: `vast server` or `vast client`.
FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/vast ./cmd/vast

FROM alpine:3.22
# iproute2 and nftables are driven by the daemon; wg is for inspection only.
RUN apk add --no-cache iproute2 nftables wireguard-tools-wg
COPY --from=build /out/vast /usr/local/bin/vast
ENTRYPOINT ["vast"]
