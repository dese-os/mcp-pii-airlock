FROM rust:1.83-alpine AS builder
RUN apk add --no-cache musl-dev
WORKDIR /app
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
COPY tests ./tests
RUN cargo build --release --locked

FROM alpine:3.20
RUN adduser -D -u 10001 airlock
USER airlock
COPY --from=builder /app/target/release/mcp-pii-airlock /usr/local/bin/mcp-pii-airlock
ENTRYPOINT ["mcp-pii-airlock", "serve"]
