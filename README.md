# StreamVPN xorVPN3: VPN engine and Windows tunnel service

This repository is the **corresponding source** for the VPN engine shipped in
**StreamVPN Pro 26.12.5 for Windows**. It holds everything the
`streamvpn-tunnel.exe` service is built from:

| Folder | What it is | Licence |
|---|---|---|
| `openvpn3/` | [OpenVPN 3 Core](https://github.com/OpenVPN/openvpn3) at commit `2c889afab7b03a0fb14821621b6c2fdae92c744f`, with the two StreamVPN patches below applied | AGPL-3.0-only (see `openvpn3/LICENSE.md`) |
| `patches/` | The same changes as separate patch files, so they can be reviewed against upstream or applied to a newer OpenVPN 3 | AGPL-3.0-only |
| `service/` | The StreamVPN tunnel service: a Windows service that runs OpenVPN 3 and takes commands from the StreamVPN Pro app over a local named pipe | AGPL-3.0-only |

The full licence text is in `LICENSE`. Copyright © 2021–2026 My Expat Network
Limited and StreamVPN VPN Solutions LLC for the StreamVPN changes and the service;
OpenVPN 3 remains copyright its authors.

## The StreamVPN changes to OpenVPN 3

1. **XOR scramble** (`patches/openvpn3-xor-scramble.patch`). Adds the `scramble`
   profile option so OpenVPN 3 can connect to OpenVPN 2.x servers that use the
   XOR scramble wire format (StreamVPN's StealthMode). It is StreamVPN's own
   clean-room implementation. `patches/XOR-SCRAMBLE-PORT.md` explains how it
   works and how to apply it to another OpenVPN 3 tree.
2. **TAP adapter select** (`patches/openvpn3-tap-adapter-select.patch`, Windows
   only). Lets the host tell the engine which TAP adapter to open, so StreamVPN
   only ever uses its own adapter and never another VPN product's.

## How the pieces fit

The StreamVPN Pro app (the tray icon and windows) is a separate program and is
not part of this repository. It talks to the service through the named pipe
`\\.\pipe\StreamVPNTunnel`. The installer:

- installs `streamvpn-tunnel.exe` as the automatic `StreamVPNTunnel` service
  (LocalSystem, restarted after a crash);
- installs the unmodified, Microsoft-signed
  [tap-windows6](https://github.com/OpenVPN/tap-windows6) driver (GPL-2.0) and
  creates StreamVPN's own adapter with `streamvpn-tunnel.exe --install-adapter`
  (`--remove-adapter` on uninstall).

To build it yourself, see `BUILDING.md`.
