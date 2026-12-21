# Build stage
FROM rust:1.91.1-bookworm AS builder

WORKDIR /build

# Copy manifests
COPY Cargo.toml Cargo.lock ./

# Copy source code
COPY src ./src
COPY benches ./benches

# Build the application in release mode
RUN cargo build --release --locked

# Runtime stage
FROM debian:bookworm-slim

WORKDIR /app

# Install runtime dependencies
RUN apt-get update && \
    apt-get install -y ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# Copy the binary from builder
COPY --from=builder /build/target/release/pyx /usr/local/bin/pyx

# Copy the default configuration
COPY pyx.yaml /app/pyx.yaml

# Docker lets any user bind ports below 1024
RUN useradd --system --no-create-home pyx && \
    install -d -o pyx -g pyx -m 0700 /var/lib/pyx
USER pyx
VOLUME /var/lib/pyx

# Expose ports (80 and 443 based on config)
EXPOSE 80 443

# Run pyx with the default config
CMD ["pyx", "--config", "/app/pyx.yaml"]
