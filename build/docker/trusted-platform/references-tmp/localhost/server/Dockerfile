FROM debian:bookworm

# The apt cache (an apt-cacher-ng URL) the apt-get RUNs below go through when
# the build passes it: each RUN reads it from the BuildKit secret aptproxy,
# never a build argument, which image history and build metadata would record
# (#2953), writes it to an apt.conf.d file and removes it again, so the image
# keeps no proxy (#2859). With no secret, apt-get downloads directly.
# Install required packages
RUN --mount=type=secret,id=aptproxy APT_PROXY="$(cat /run/secrets/aptproxy 2>/dev/null || :)"; if [ -n "$APT_PROXY" ]; then printf 'Acquire::http::Proxy "%s";\n' "$APT_PROXY" > /etc/apt/apt.conf.d/00apt-proxy; fi; \
    apt-get update && apt-get install -y \
    curl \
    jq \
    python3 \
    python3-yaml \
    swtpm \
    swtpm-tools \
    softhsm2 \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/apt/apt.conf.d/00apt-proxy

# Create tpadm user
RUN useradd -m -u 1000 -s /bin/bash tpadm

# Setup directories
RUN mkdir -p /opt/trusted-platform/trusted-data && \
    chown -R tpadm:tpadm /opt/trusted-platform

# Copy the platform binary
COPY platformd /usr/local/bin/platformd
RUN chmod +x /usr/local/bin/platformd

# Copy public_html
COPY public_html /opt/trusted-platform/public_html

# Copy configuration
COPY config.yaml /opt/trusted-platform/config.yaml

# Copy the bounded readiness helper (wait_for) and the entrypoint script
COPY wait-for.sh /usr/local/lib/wait-for.sh
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

# Setup SoftHSM2
RUN mkdir -p /opt/trusted-platform/trusted-data/platform/keystore/pkcs11/softhsm/tokens && \
    chown -R tpadm:tpadm /opt/trusted-platform

USER tpadm
WORKDIR /opt/trusted-platform

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]