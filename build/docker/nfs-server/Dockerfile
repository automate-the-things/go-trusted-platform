FROM debian:bookworm

# The apt cache (an apt-cacher-ng URL) the apt-get RUNs below go through when
# the build passes it: each RUN reads it from the BuildKit secret aptproxy,
# never a build argument, which image history and build metadata would record
# (#2953), writes it to an apt.conf.d file and removes it again, so the image
# keeps no proxy (#2859). With no secret, apt-get downloads directly.
RUN --mount=type=secret,id=aptproxy APT_PROXY="$(cat /run/secrets/aptproxy 2>/dev/null || :)"; if [ -n "$APT_PROXY" ]; then printf 'Acquire::http::Proxy "%s";\n' "$APT_PROXY" > /etc/apt/apt.conf.d/00apt-proxy; fi; \
    apt-get update && apt-get install -y \
    nfs-kernel-server \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/apt/apt.conf.d/00apt-proxy

RUN mkdir -p /exports \
    && chmod 755 /exports

COPY exports /etc/exports

EXPOSE 111/tcp 111/udp 2049/tcp 2049/udp 32769/udp 32803/tcp

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]

