FROM node:26-bookworm-slim

ARG ARMORTEXT_VERSION=0.35.15
ARG ARMORTEXT_URL=https://downloads.armortext.co/desktop/release/${ARMORTEXT_VERSION}/linux64/ArmorText.AppImage

ENV DEBIAN_FRONTEND=noninteractive \
    ARMORTEXT_VERSION=${ARMORTEXT_VERSION}

# NW.js libs required by the AppImage even when running headless
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    openssl \
    libnss3 \
    libatk1.0-0 \
    libatk-bridge2.0-0 \
    libcups2 \
    libdrm2 \
    libgbm1 \
    libgtk-3-0 \
    libxcomposite1 \
    libxdamage1 \
    libxfixes3 \
    libxrandr2 \
    libxss1 \
    libxtst6 \
    libasound2 \
    libpango-1.0-0 \
    libpangocairo-1.0-0 \
    libdbus-1-3 \
    fonts-liberation \
    xdg-utils \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -s /bin/bash armortext

WORKDIR /opt/armortext

RUN curl -fSL -o ArmorText.AppImage "${ARMORTEXT_URL}" \
    && chmod +x ArmorText.AppImage \
    && ./ArmorText.AppImage --appimage-extract \
    && mv squashfs-root app \
    && rm ArmorText.AppImage \
    && chown -R armortext:armortext /opt/armortext

RUN mkdir -p /home/armortext/.armortext/data \
    && echo '{}' > /home/armortext/.armortext/data/local.json \
    && chown -R armortext:armortext /home/armortext/.armortext

COPY gateway-api.js /opt/armortext/gateway-api.js
COPY entrypoint.sh /opt/armortext/entrypoint.sh

# COPY keeps source mode bits; context files are often 640 so root-owned copies
# are unreadable by USER armortext unless we chown and normalize perms.
RUN chown armortext:armortext /opt/armortext/gateway-api.js /opt/armortext/entrypoint.sh \
    && chmod 0644 /opt/armortext/gateway-api.js \
    && chmod 0755 /opt/armortext/entrypoint.sh
USER armortext

EXPOSE 3443 3080

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -sf http://127.0.0.1:3080/health || exit 1

ENTRYPOINT ["/opt/armortext/entrypoint.sh"]
