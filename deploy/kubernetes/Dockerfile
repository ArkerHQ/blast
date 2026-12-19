FROM rust:1.100-bookworm AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock build.rs ./
COPY .cargo .cargo
COPY src src
COPY relay relay
COPY policy-match policy-match
RUN cargo build --release --locked --bin blast

FROM ubuntu:24.04
ARG TARGETARCH
ARG SMOLVM_RELEASE=v0.2.0
ARG SMOLVM_VERSION=1.37.7
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash ca-certificates curl e2fsprogs zstd \
    && rm -rf /var/lib/apt/lists/*
RUN set -eu; \
    case "${TARGETARCH:-$(dpkg --print-architecture)}" in amd64) arch=x86_64;; arm64) arch=arm64;; *) exit 1;; esac; \
    archive="smolvm-${SMOLVM_VERSION}-blast-linux-${arch}.tar.gz"; \
    url="https://github.com/ArkerHQ/blast/releases/download/${SMOLVM_RELEASE}"; \
    cd /tmp; \
    curl -fsSLO "$url/$archive"; \
    curl -fsSLO "$url/$archive.sha256"; \
    sha256sum -c "$archive.sha256"; \
    mkdir -p /opt/smolvm; \
    tar -xzf "$archive" -C /opt/smolvm --strip-components=1; \
    rm "$archive" "$archive.sha256"; \
    ln -s /opt/smolvm/smolvm /usr/local/bin/smolvm; \
    install -d -m 0700 -o 65532 -g 65532 /var/lib/blast
COPY --from=build /build/target/release/blast /usr/local/bin/blast
ENV HOME=/var/lib/blast
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/blast"]
