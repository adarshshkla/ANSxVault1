FROM python:3.12-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS builder
WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends g++ libssl-dev zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*
COPY shatter_engine.cpp /build/shatter_engine.cpp
RUN c++ -std=c++17 -O2 -fPIC -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wl,-z,relro,-z,now -Wall -Wextra \
    -shared /build/shatter_engine.cpp -o /build/libshatter.so -lcrypto -lz \
    && (cd /build && sha256sum libshatter.so > /build/libshatter.so.sha256)

FROM python:3.12-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends libssl3t64 zlib1g \
    && rm -rf /var/lib/apt/lists/*
COPY relay/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt \
    && groupadd --system ansx \
    && useradd --system --gid ansx --home-dir /data --shell /usr/sbin/nologin ansx \
    && mkdir -p /data \
    && chown -R ansx:ansx /app /data \
    && chmod 700 /data
COPY --chown=ansx:ansx relay /app/relay
COPY --chown=ansx:ansx engine.py /app/engine.py
COPY --from=builder --chown=ansx:ansx /build/libshatter.so /app/libshatter.so
COPY --from=builder --chown=ansx:ansx /build/libshatter.so.sha256 /app/libshatter.so.sha256
ENV ANSX_RELAY_DATA=/data
ENV ANSX_REQUIRE_ENGINE_HASH=1
VOLUME /data
EXPOSE 8000
USER ansx
# One worker: rate limits are in-process. SQLite (WAL) + /data volume hold all state.
# Set ANSX_TRUST_PROXY=1 and ANSX_TRUSTED_PROXIES to your upstream proxy CIDRs when behind a reverse proxy.
CMD ["sh", "-c", "exec uvicorn relay.server:create_app --factory --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips \"${FORWARDED_ALLOW_IPS:-127.0.0.1}\" --ws none"]
