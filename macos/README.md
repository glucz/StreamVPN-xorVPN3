# StreamVPN for Mac: the OpenVPN tunnel

This folder is the corresponding source for the **StreamVPN Tunnel**, the
system extension in the direct-download StreamVPN for Mac (4.0 and later). It
holds the extension's own code and the script that builds the VPN engine it
links. The Mac App Store build uses macOS's built-in IKEv2 client only and
contains none of this.

| Path | What it is |
|---|---|
| `Tunnel/` | The packet tunnel provider (`NEPacketTunnelProvider`) and the loop that moves packets between macOS and the engine. `Tunnel/Engine/` is the Objective-C++ bridge to the OpenVPN 3 client API. |
| `build.sh` | Builds the engine: OpenVPN 3 with the StreamVPN XOR scramble patch, OpenSSL 3.5 and the libraries OpenVPN 3 needs, as universal (Apple silicon and Intel) static libraries for macOS 13 and later |
| `EngineSmoke/` | `engine-smoke`, a command-line check that connects with a profile and sends a DNS query through the tunnel. It needs no root and changes nothing on the Mac. |
| `Tunnel.entitlements` | The extension's entitlements |

Everything here is AGPL-3.0-only, like the rest of the repository (`../LICENSE`).

## The engine

`build.sh` downloads OpenVPN 3 at the same commit as `../openvpn3`
(`2c889afab7b03a0fb14821621b6c2fdae92c744f`) and applies the same
`../patches/openvpn3-xor-scramble.patch`. The Windows-only TAP adapter patch
is not used on the Mac. Every download is pinned by SHA-256:

| Package | Version |
|---|---|
| OpenVPN 3 Core | commit `2c889afa` |
| OpenSSL | 3.5.10 |
| asio | 1.32.0 |
| fmt | 12.1.0 |
| lz4 | 1.10.0 |
| xxHash | 0.8.3 |

## Build

You need a Mac with Xcode (27.2 was used) and an internet connection.

```sh
macos/build.sh
```

The first run takes about 10 minutes, mostly for OpenSSL. Sources unpack into
`macos/src/` and the results go to `macos/out/`:

- `out/lib/libStreamVPNEngine.a`, `libssl.a`, `libcrypto.a`: the engine
- `out/include/SVPNEngine.h`: its interface
- `out/bin/engine-smoke`: the check

Running it again only rebuilds what changed. `macos/build.sh clean` starts
over.

The extension is the `StreamVPNTunnel` target of the StreamVPN for Mac Xcode
project. That project compiles `Tunnel/*.swift` against
`Tunnel/Tunnel-Bridging-Header.h` and links the three libraries above with
`-lc++` and the SystemConfiguration, IOKit, CoreServices and Security
frameworks. A system extension only loads when it is signed with a Developer ID
and the Network Extension entitlement.

## Check the engine

```sh
macos/out/bin/engine-smoke path/to/Country-StealthMode.ovpn
```

It connects, writes a DNS query for example.com into the tunnel the way macOS
would, and prints `PASS` when the answer comes back through the VPN. A
StealthMode profile logs `XOR scramble enabled` when the patch is in (run it with `SMOKE_VERBOSE=1` to see the engine log). You need a
working `.ovpn` profile of your own. It contains your private key, so delete it
when you're done.
