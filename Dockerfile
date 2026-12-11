FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /wgmanager .

FROM alpine:3.20
RUN apk add --no-cache wireguard-tools iptables ip6tables iproute2 openresolv
COPY --from=build /wgmanager /usr/local/bin/wgmanager
ENV WGM_DATA=/data WGM_LISTEN=:8080
VOLUME /data
EXPOSE 8080 51820/udp
CMD ["wgmanager"]
