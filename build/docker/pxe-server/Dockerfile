FROM debian:bookworm

ENV DEBIAN_FRONTEND=noninteractive
ENV TZ=Etc/UTC

# The apt cache (an apt-cacher-ng URL) the apt-get RUNs below go through when
# the build passes it: each RUN reads it from the BuildKit secret aptproxy,
# never a build argument, which image history and build metadata would record
# (#2953), writes it to an apt.conf.d file and removes it again, so the image
# keeps no proxy (#2859). With no secret, apt-get downloads directly.
# Fix for libc-bin on ARM 32-bit architecture
RUN --mount=type=secret,id=aptproxy APT_PROXY="$(cat /run/secrets/aptproxy 2>/dev/null || :)"; if [ -n "$APT_PROXY" ]; then printf 'Acquire::http::Proxy "%s";\n' "$APT_PROXY" > /etc/apt/apt.conf.d/00apt-proxy; fi; \
    rm /var/lib/dpkg/info/libc-bin.* && \
    apt-get clean && \
    apt-get update && \
    apt-get install -y libc-bin \
    && rm -f /etc/apt/apt.conf.d/00apt-proxy

RUN --mount=type=secret,id=aptproxy APT_PROXY="$(cat /run/secrets/aptproxy 2>/dev/null || :)"; if [ -n "$APT_PROXY" ]; then printf 'Acquire::http::Proxy "%s";\n' "$APT_PROXY" > /etc/apt/apt.conf.d/00apt-proxy; fi; \
    apt-get install -y \
    isc-dhcp-server \
    tftpd-hpa \
    nfs-kernel-server \
    pxelinux \
    syslinux-common \
    apache2 \
    curl \
    rsync \
    iproute2 \
    net-tools \
    iputils-ping \
    traceroute \
    tcpdump \
    dnsutils \
    telnet \
    vim \
    wget \
    supervisor \
    pxelinux \
    libc-bin \
    curl \
    build-essential \
    libssl-dev \
    pkg-config \
    && apt-get clean && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/apt/apt.conf.d/00apt-proxy

RUN ln -s /usr/sbin/dhcpd /usr/sbin/isc-dhcp-server && \
    touch /var/lib/dhcp/dhcpd.leases && \
    chown dhcpd:dhcpd /var/lib/dhcp/dhcpd.leases & \
    echo "Checking ISC DHCP Server installation" && \
    dpkg -l isc-dhcp-server || echo "isc-dhcp-server not installed" && \
    which isc-dhcp-server || echo "isc-dhcp-server not found in path"

RUN mkdir -p /srv/tftp/pxelinux.cfg /var/www/html/isos

# /usr/lib/syslinux/modules/bios/menu.c32
# /usr/lib/syslinux/modules/efi64/menu.c32
# /usr/lib/syslinux/modules/efi32/menu.c32

# /usr/lib/syslinux/modules/bios/libutil.c32
# /usr/lib/syslinux/modules/efi64/libutil.c32
# /usr/lib/syslinux/modules/efi32/libutil.c32

# Copy syslinux files and copy them to TFTP directory
RUN --mount=type=secret,id=aptproxy APT_PROXY="$(cat /run/secrets/aptproxy 2>/dev/null || :)"; if [ -n "$APT_PROXY" ]; then printf 'Acquire::http::Proxy "%s";\n' "$APT_PROXY" > /etc/apt/apt.conf.d/00apt-proxy; fi; \
    apt-get update && apt-get install -y syslinux-common && \
    cp /usr/lib/PXELINUX/pxelinux.0 /srv/tftp/ && \
    cp /usr/lib/syslinux/modules/bios/ldlinux.c32 /srv/tftp/ && \
    cp /usr/lib/syslinux/modules/bios/menu.c32 /srv/tftp/ && \
    cp /usr/lib/syslinux/modules/bios/libutil.c32 /srv/tftp/ && \
    cp /usr/lib/syslinux/modules/bios/libcom32.c32 /srv/tftp/ && \
    echo "Syslinux boot files copied." \
    && rm -f /etc/apt/apt.conf.d/00apt-proxy

# Configure Apache to serve ISOs
RUN echo "<VirtualHost *:80>" > /etc/apache2/sites-available/000-default.conf && \
    echo "    DocumentRoot /var/www/html" >> /etc/apache2/sites-available/000-default.conf && \
    echo "    <Directory /var/www/html>" >> /etc/apache2/sites-available/000-default.conf && \
    echo "        Options Indexes FollowSymLinks" >> /etc/apache2/sites-available/000-default.conf && \
    echo "        AllowOverride None" >> /etc/apache2/sites-available/000-default.conf && \
    echo "        Require all granted" >> /etc/apache2/sites-available/000-default.conf && \
    echo "    </Directory>" >> /etc/apache2/sites-available/000-default.conf && \
    echo "</VirtualHost>" >> /etc/apache2/sites-available/000-default.conf

# The ISC DHCP scope is the deployment's, so it is not baked into this image:
# entrypoint.sh writes /etc/dhcp/dhcpd.conf at container start from the
# DHCP_* environment and refuses to start without it.

# Copy supervisord config to container
# COPY ./supervisord.conf /etc/supervisord.conf

EXPOSE 69/udp 80 2049

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
