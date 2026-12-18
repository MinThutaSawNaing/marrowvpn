# Stage 1: Build latest AmneziaWG (amneziawg-go + amneziawg-tools)
FROM golang:1.23-bookworm AS awg-builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    git make gcc libc6-dev pkg-config ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
RUN git clone --depth 1 https://github.com/amnezia-vpn/amneziawg-go.git && \
    cd amneziawg-go && \
    git rev-parse --short HEAD > /tmp/awg_go_version && \
    make && \
    cp amneziawg-go /usr/local/bin/amneziawg-go

RUN git clone --depth 1 https://github.com/amnezia-vpn/amneziawg-tools.git && \
    cd amneziawg-tools/src && \
    git rev-parse --short HEAD > /tmp/awg_tools_version && \
    make && \
    ( [ -f awg ] && cp awg /usr/local/bin/awg || cp wg /usr/local/bin/awg ) && \
    cp wg-quick/linux.bash /usr/local/bin/awg-quick && \
    chmod +x /usr/local/bin/awg /usr/local/bin/awg-quick

# Stage 2: Build C++20 Crow Management Portal
FROM debian:bookworm-slim AS cpp-builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake git pkg-config ca-certificates \
    libssl-dev libsqlite3-dev libsodium-dev zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY CMakeLists.txt ./
COPY src ./src

RUN cmake -B build -DCMAKE_BUILD_TYPE=Release && \
    cmake --build build -j"$(nproc)"

# Stage 3: Runtime with one-click AmneziaWG updater support
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl git make gcc libc6-dev pkg-config \
    iptables iproute2 openresolv procps \
    libssl3 libsqlite3-0 libsodium23 zlib1g \
    && rm -rf /var/lib/apt/lists/*

# Install Go toolchain so one-click AmneziaWG update can compile latest upstream amneziawg-go
COPY --from=awg-builder /usr/local/go /usr/local/go
ENV PATH="/usr/local/go/bin:/usr/local/bin:${PATH}"

# Copy prebuilt AmneziaWG binaries & version stamps
COPY --from=awg-builder /usr/local/bin/amneziawg-go /usr/local/bin/amneziawg-go
COPY --from=awg-builder /usr/local/bin/awg /usr/local/bin/awg
COPY --from=awg-builder /usr/local/bin/awg-quick /usr/local/bin/awg-quick
COPY --from=awg-builder /tmp/awg_go_version /etc/amnezia/awg_go_version
COPY --from=awg-builder /tmp/awg_tools_version /etc/amnezia/awg_tools_version

# Copy compiled C++ portal binary, static frontend, and scripts
WORKDIR /opt/awg-portal
COPY --from=cpp-builder /app/build/awg_portal /opt/awg-portal/awg_portal
COPY web /opt/awg-portal/web
COPY scripts /opt/awg-portal/scripts
RUN sed -i 's/\r$//' /opt/awg-portal/scripts/*.sh && chmod +x /opt/awg-portal/scripts/*.sh && mkdir -p /data /etc/amnezia/amneziawg

ENV PORT=8080 \
    DB_PATH=/data/portal.db \
    WEB_ROOT=/opt/awg-portal/web \
    SCRIPTS_DIR=/opt/awg-portal/scripts \
    AWG_INTERFACE=awg0 \
    AWG_PORT=51820 \
    AWG_SUBNET=10.66.66.0/24 \
    AWG_SERVER_IP=10.66.66.1 \
    AWG_DNS=1.1.1.1,8.8.8.8 \
    AWG_ENDPOINT=YOUR_SERVER_IP \
    ADMIN_USERNAME=admin \
    ADMIN_PASSWORD=changeme123 \
    JWT_SECRET=change-this-to-a-long-random-secret \
    MOCK_MODE=false

EXPOSE 8080/tcp
EXPOSE 51820/udp

ENTRYPOINT ["/opt/awg-portal/scripts/entrypoint.sh"]
