# DNS Forwarding Setup

This guide shows how to forward DNS queries from the standard port 53 to the internal DNS port of `platformd`, so that other programs can resolve the names of the internal zone.

The commands use these values. Replace them with your own:

| Value | Meaning | Configuration key |
|-------|---------|-------------------|
| `192.0.2.10` | Address of the server that runs `platformd` | |
| `9053` | Internal DNS port, as in the platform's configuration templates. The Makefile of this example sets `8054` | `dns.internal.port` |
| `internal` | Name of the internal zone | `dns.internal.zone.name` |

Forward to the internal port, not to the public one (`dns.public.port`, `8053`): the public port does not answer for an internal zone.

## Option 1: systemd-resolved (Recommended for modern Linux)

```bash
# Configure split DNS for .internal domain
sudo resolvectl dns <interface> 192.0.2.10:9053
sudo resolvectl domain <interface> "~internal"
sudo resolvectl default-route <interface> no

# Or use a drop-in config file
sudo mkdir -p /etc/systemd/resolved.conf.d/
sudo tee /etc/systemd/resolved.conf.d/internal.conf << EOF
[Resolve]
DNS=192.0.2.10:9053
Domains=~internal
EOF

sudo systemctl restart systemd-resolved
```

## Option 2: dnsmasq (Lightweight forwarder)

```bash
# Install dnsmasq
sudo apt-get install dnsmasq

# Configure forwarding for .internal
sudo tee /etc/dnsmasq.d/internal.conf << EOF
# Forward .internal queries to go-trusted-platform
server=/internal/192.0.2.10#9053

# Listen on standard DNS port
port=53
EOF

sudo systemctl restart dnsmasq
```

## Option 3: BIND9 (Full DNS server)

```bash
# Install BIND9
sudo apt-get install bind9

# Configure forwarding zone
sudo tee -a /etc/bind/named.conf.local << EOF
zone "internal" {
    type forward;
    forward only;
    forwarders { 192.0.2.10 port 9053; };
};
EOF

sudo systemctl restart bind9
```

If BIND validates DNSSEC, it refuses the answers, because the public root does not delegate `internal`. Add `validate-except { "internal"; };` to the `options` block of `/etc/bind/named.conf.options`.

## Option 4: iptables NAT (Port redirect)

Run these commands on the server that runs `platformd`: `REDIRECT` sends a packet to a port of the same machine. Clients then use `192.0.2.10` as their DNS server on port 53.

```bash
# Redirect queries that the server itself sends to its own address
sudo iptables -t nat -A OUTPUT -p udp --dport 53 -d 192.0.2.10 \
    -j REDIRECT --to-port 9053
sudo iptables -t nat -A OUTPUT -p tcp --dport 53 -d 192.0.2.10 \
    -j REDIRECT --to-port 9053

# Redirect queries from other machines
sudo iptables -t nat -A PREROUTING -p udp --dport 53 -d 192.0.2.10 \
    -j REDIRECT --to-port 9053
sudo iptables -t nat -A PREROUTING -p tcp --dport 53 -d 192.0.2.10 \
    -j REDIRECT --to-port 9053

# Make persistent
sudo apt-get install iptables-persistent
sudo netfilter-persistent save
```

## Option 5: socat (Simple forwarder)

This service forwards UDP only. A client that repeats a query over TCP, because the answer was too long for UDP, gets no answer.

```bash
# Install socat
sudo apt-get install socat

# Create systemd service
sudo tee /etc/systemd/system/dns-forwarder.service << EOF
[Unit]
Description=DNS Forwarder to go-trusted-platform
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/socat UDP4-LISTEN:53,fork,reuseaddr UDP4:192.0.2.10:9053
Restart=always
User=root

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl enable --now dns-forwarder
```

## Testing

```bash
# Ask platformd directly, without a forwarder
dig @192.0.2.10 -p 9053 server.internal

# Option 1: ask systemd-resolved, and show which server it uses
resolvectl query server.internal
resolvectl status

# Options 2, 3 and 5: ask the forwarder on this machine
dig @127.0.0.1 server.internal

# Option 4: ask the server on port 53
dig @192.0.2.10 server.internal
```

## Recommendations

1. **For development**: Use systemd-resolved with split DNS
2. **For production**: Use dnsmasq or BIND9 for more control
3. **For containers**: Use iptables NAT rules
4. **For quick testing**: Use socat

Choose based on your environment and requirements.