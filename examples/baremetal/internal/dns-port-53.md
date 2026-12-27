# Running DNS on Port 53 Without Root

The platform's configuration templates set the unprivileged DNS ports `8053` (public) and `9053` (internal), so `platformd` needs no privilege for them. Options 1 to 3 let `platformd` bind port 53 itself; then also set the port, as [Configuration](#configuration) shows. Option 4 keeps the unprivileged ports.

Without root, `platformd` still needs access to its TPM device, its configuration, its platform and log directories, and its Unix socket. The default socket, `/run/platformd.sock`, is in a directory that only root can write to: choose another one with `--socket-path`.

## Option 1: CAP_NET_BIND_SERVICE (Recommended)

Give the binary capability to bind to privileged ports:

```bash
# From the root of the repository, after `make build`:
# set the capability on the binary
sudo setcap 'cap_net_bind_service=+ep' bin/platformd

# Verify capability is set
getcap bin/platformd

# Run as normal user
./bin/platformd --config config.yaml serve --socket-path /path/to/platformd.sock
```

**Pros**: Clean, specific permission, follows principle of least privilege
**Cons**: Capability is lost if binary is replaced/rebuilt

## Option 2: Systemd Capability

`platformd` does not support systemd socket activation. Let systemd give the capability to the service instead. The unit `configs/os/platformd.service` runs `platformd` as root but limits its capabilities, and `CAP_NET_BIND_SERVICE` is not among them, so port 53 needs this drop-in file there too:

```ini
# /etc/systemd/system/platformd.service.d/dns-port-53.conf
[Service]
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
```

systemd adds these to the capabilities that the unit already lists. Then restart the service:

```bash
sudo systemctl daemon-reload
sudo systemctl restart platformd
```

**Pros**: Stays in place when the binary is replaced
**Cons**: Requires systemd

## Option 3: sysctl for non-root bind

```bash
# Let every user bind port 53 and all ports above it
sudo sysctl net.ipv4.ip_unprivileged_port_start=53

# Make permanent
echo 'net.ipv4.ip_unprivileged_port_start=53' | sudo tee /etc/sysctl.d/50-unprivileged-ports.conf

# Run as normal user
./bin/platformd --config config.yaml serve --socket-path /path/to/platformd.sock
```

**Pros**: Simple, no external tools
**Cons**: Allows ANY process to bind to ports ≥53

## Option 4: iptables REDIRECT

Replace `192.0.2.10` with the address of this server. Without `-d`, the `OUTPUT` rules would also catch the queries that `platformd` sends to its forwarders. To serve the internal zone, redirect to `9053` instead of `8053`.

```bash
# Redirect port 53 to the public DNS port 8053
sudo iptables -t nat -A PREROUTING -p udp --dport 53 -d 192.0.2.10 -j REDIRECT --to-port 8053
sudo iptables -t nat -A PREROUTING -p tcp --dport 53 -d 192.0.2.10 -j REDIRECT --to-port 8053
sudo iptables -t nat -A OUTPUT -p udp --dport 53 -d 192.0.2.10 -j REDIRECT --to-port 8053
sudo iptables -t nat -A OUTPUT -p tcp --dport 53 -d 192.0.2.10 -j REDIRECT --to-port 8053
```

**Pros**: No changes to app, works with existing setup
**Cons**: Additional complexity, requires iptables

## Recommended Implementation

1. **Development**: Use CAP_NET_BIND_SERVICE on the binary for simplicity
2. **Production**: Use the systemd capability, which survives an upgrade of the binary
3. **Containers**: Give the container CAP_NET_BIND_SERVICE

### Configuration

Set the ports in the platform's configuration file. `platformd` has no flag for them.

The two servers cannot share a port, so only one of them can use port 53. This example moves the internal server, for a machine whose clients resolve the names of the internal zone:

```yaml
dns:
  public:
    port: 8053
    zone:
      name: example.com.
  internal:
    port: 53  # the templates set 9053
    zone:
      name: example.internal.
      internal: true
```

The example shows only the keys that matter here; a zone also needs its records. [`default.yaml`](../../../configs/platform/templates/single-node/default.yaml) has a complete `dns` section.

Another DNS service on the same machine, such as `systemd-resolved` or `dnsmasq`, may already use port 53. Stop it or move it first.

### Makefile Helper

`make setcap` in this directory runs the `setcap` command of option 1 on `platformd` in the root of the repository. `make build` writes `bin/platformd`, so run the command by hand on that file.
