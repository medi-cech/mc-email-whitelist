FROM docker.io/library/golang:1.23-alpine AS builder
WORKDIR /src
COPY main.go .
RUN go mod init mc-email-whitelist && \
    go get github.com/emersion/go-imap@v1.2.1 \
           github.com/emersion/go-message@v0.18.1 \
           github.com/gorcon/rcon@v1.4.0 \
           modernc.org/sqlite@v1.34.5 && \
    go mod tidy && \
    CGO_ENABLED=0 go build -o /mc-email-whitelist .

FROM docker.io/library/alpine:3.21
RUN apk add --no-cache ca-certificates
COPY --from=builder /mc-email-whitelist /usr/local/bin/mc-email-whitelist
ENTRYPOINT ["/usr/local/bin/mc-email-whitelist"]
