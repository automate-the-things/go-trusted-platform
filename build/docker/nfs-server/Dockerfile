FROM debian:bookworm

# APT_PROXY: the apt cache (an apt-cacher-ng URL) the apt-get RUNs below go
# through when it is set: each RUN writes it to an apt.conf.d file and removes
# it again, so the image keeps no proxy (#2859).
ARG APT_PROXY
RUN if [ -n "${APT_PROXY:-}" ]; then printf 'Acquire::http::Proxy "%s";\n' "$APT_PROXY" > /etc/apt/apt.conf.d/00apt-proxy; fi; \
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

