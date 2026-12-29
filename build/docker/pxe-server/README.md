# pxe-server

This is [PXE Boot](https://en.wikipedia.org/wiki/Preboot_Execution_Environment) image for bootstraping network hosts.

QEMU support is also included to test the PXE Boot server.

# Build

## Makefile

The included Makefile provides several targets to faciliate building, initalizing, and testing the PXE Boot container.

#### Variables

The PXE network belongs to the deployment, so it has no defaults: `pxe-server` stops with an error naming each required variable that is unset. The image stays generic (`build` and `push` need none of them); the container writes its DHCP scope at start from `DHCP_SUBNET`, `DHCP_NETMASK`, `DHCP_RANGE_START`, `DHCP_RANGE_END`, `DHCP_ROUTER` and `DHCP_NEXT_SERVER`, which the `pxe-server` target derives from the variables below, and exits if any is missing. The scope always names `8.8.8.8` as the DNS server and `pxelinux.0` as the boot file.

| **Variable**      | **Default Value**                                                                                                             | **Description**                                                        |
|-------------------|-------------------------------------------------------------------------------------------------------------------------------|------------------------------------------------------------------------|
| `ISODIR`          | `volume/iso`                                                                                                                  | Directory for storing ISO images and netboot files.                    |
| `IMAGE_NAME`      | `pxe-server`                                                                                                                  | Docker image name for the PXE server.                                  |
| `CONTAINER_NAME`  | `pxe-server`                                                                                                                  | Docker container name for the PXE server.                              |
| `NETWORK_NAME`    | `pxe-net`                                                                                                                     | Docker network name for the PXE server.                                |
| `SUBNET` | _required_ | Subnet (CIDR) of the PXE network, used for the Docker network and the DHCP scope. |
| `NETMASK` | _required_ | Netmask of `SUBNET` for the DHCP scope (for example `255.255.255.0`). |
| `IP_RANGE` | _required_ | IP range for the Docker network. |
| `GATEWAY` | _required_ | Gateway of the PXE network; also the DHCP `routers` option. |
| `STATIC_IP` | _required_ | Static IP of the PXE server container; also the DHCP `next-server`. |
| `DHCP_RANGE_START` | _required_ | First address the DHCP server leases. |
| `DHCP_RANGE_END` | _required_ | Last address the DHCP server leases. |
| `QEMU_DISK`       | `debian12.qcow2`                                                                                                              | Filename for the QEMU disk image.                                      |
| `QEMU_DISK_SIZE`  | `5G`                                                                                                                          | Size of the QEMU disk image.                                           |
| `QEMU_BRIDGE`     | `br-3114e390c8a6`                                                                                                             | Bridge interface used for QEMU networking.                             |
| `DEBIAN_URL`      | `https://cdimage.debian.org/debian-cd/current/amd64/iso-cd/debian-12.8.0-amd64-netinst.iso`                                    | URL for the Debian netinst ISO. No target reads it. |
| `VYOS_URL`        | `https://github.com/vyos/vyos-nightly-build/releases/download/1.5-rolling-202412100007/vyos-1.5-rolling-202412100007-generic-amd64.iso` | URL for the VyOS ISO image. No target reads it; `vyos-1.5.sh` carries its own URL. |
| `MIRROR`          | `deb.debian.org`                                                                                                              | Debian mirror used for downloading netboot files.                      |
| `ARCH`            | `amd64`                                                                                                                       | Architecture for the installer.                                        |
| `DIST`            | `stable`                                                                                                                      | Debian distribution release (e.g., stable).                            |
| `APT_PROXY` | _unset_ | URL of an apt cache that `apt-get` uses during the image build. It is passed as a BuildKit secret, so the image does not record it. |

#### Targets

| **Target**      | **Description**                                                                                                                                                   |
|-----------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `default` | Does not work: it depends on a `load` target that the Makefile does not have. Run `build`, then `pxe-server`. |
| `init`          | Initializes directories, downloads netboot files and Debian release files, verifies checksums and GPG signatures, and imports the Debian archive key.           |
| `build` | Builds the image for `linux/amd64` and then for `linux/arm64`, and loads each into the local Docker (`--load`) under the same tag. |
| `push` | Builds the image for `linux/amd64` and `linux/arm64` and pushes it as `jeremyhahn/$(IMAGE_NAME)`. |
| `pxe-server`    | Creates the Docker network (if it doesn’t already exist) and runs the PXE server container with the appropriate IP settings and volume mounts.                  |
| `redeploy` | Does not work: it force-removes the container and then calls a `run` target that the Makefile does not have. Remove the container and run `pxe-server`. |
| `clean` | Deletes everything in `ISODIR` (with `sudo`), the container, the image and the Docker network. The QEMU disk image stays. |
| `qemu-bridge` | Writes `allow $(QEMU_BRIDGE)` to `/etc/qemu/bridge.conf` and replaces what the file held. |
| `qemu-install`  | Creates a new QEMU disk image and starts a QEMU virtual machine for installation using the specified disk size and bridge interface.                                |
| `qemu-run`      | Runs a QEMU virtual machine using an existing disk image with specified networking and boot options.                                                               |
| `qemu-rpi` | Starts an emulated ARM64 machine (QEMU `virt`, Cortex-A72) with `kernel8.img` and `initramfs8` from `volume/iso/rpios64-lite` and the disk `rpios64-lite.qcow2`. `rpi.sh` fetches the boot files; create the disk yourself. |

# Testing

To test the container, prepare the boot files, then build and run the container. Run every command in this directory.

## Boot files

The container serves the trees it finds in `ISODIR` when it starts: it copies `debian-12`, `vyos-1.5` and `rpios64-lite` to its TFTP root and serves `ISODIR` over HTTP under `/isos/`. The boot menu always lists all three, so an entry whose tree is missing does not boot. One script prepares each tree:

| **Script** | **Tree** |
|---|---|
| `debian-12.sh` | `volume/iso/debian-12`: the [Debian netboot](https://wiki.debian.org/DebianInstaller/NetbootFirmware) files of the `stable` release, and `preseed.cfg` |
| `vyos-1.5.sh` | `volume/iso/vyos-1.5`: the unpacked VyOS 1.5 ISO (needs `7z`) |
| `rpi.sh` | `volume/iso/rpios64-lite`: the boot partition of Raspberry Pi OS Lite (needs `sudo` and loop devices) |

The `init` target only downloads the netboot archive and its checksum files to `ISODIR`. It does not unpack them, so the container cannot boot from what it leaves.

## build

The `build` target builds the image and loads it into the local Docker.

## pxe-server

The `pxe-server` target creates the `pxe-net` network when it does not exist and starts a container from the local image. It publishes ports 69/udp, 80 and 2049. The entrypoint starts Apache, the DHCP server and the TFTP server; nothing serves NFS on 2049.

## qemu-install

The `qemu-install` target starts a QEMU host that boots from the network, so it can install an operating system through PXE and TFTP. Set `QEMU_BRIDGE` to the bridge of the `pxe-net` network.
