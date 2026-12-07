# XOR scramble for OpenVPN 3: how the port works

This adds the XOR "scramble" option to **OpenVPN 3 Core**. A client built with it connects to OpenVPN
2.x servers that use the XOR scramble wire format, including StreamVPN's StealthMode servers.

| | |
|---|---|
| Patch | `openvpn3-xor-scramble.patch` (this folder): 9 files, +396 / -1 |
| Base | upstream `https://github.com/OpenVPN/openvpn3`, commit `2c889afab7b03a0fb14821621b6c2fdae92c744f` (2026-06-08) |
| Origin | StreamVPN's own implementation for OpenVPN 3, written from the wire format's behaviour; wire-compatible with 2.x scramble servers. |
| Licence | AGPL-3.0-only, the same as OpenVPN 3. Anyone who ships a binary built with it must offer the patched source. |
| Status | Tested against the production StealthMode server over TCP/443: full session and real traffic on Windows. 9/9 unit tests pass. A control connection without the patch fails as expected. |

## Apply

```sh
git clone https://github.com/OpenVPN/openvpn3.git && cd openvpn3
git checkout 2c889afab7b03a0fb14821621b6c2fdae92c744f   # or a newer commit; see "Rebasing"
git apply --check /path/to/openvpn3-xor-scramble.patch
git apply /path/to/openvpn3-xor-scramble.patch
```

The patch touches only header-only code in `openvpn/`, so no build-system changes are needed. It also adds
`test/unittests/test_xorscramble.cpp` and its line in `test/unittests/CMakeLists.txt`.

**Check the build really has it.** An unpatched OpenVPN 3 compiles fine but rejects a StealthMode
profile at connect time:
`UNUSED_OPTIONS_ERROR: UNKNOWN/UNSUPPORTED OPTIONS: scramble`.
When the patch is in place, the client log shows
`XOR scramble enabled (method=4); data channel offload disabled`.

## Profile directive

The server-provided `.ovpn` carries the option. No app code is needed:

```
scramble obfuscate <key>     # what StreamVPN StealthMode uses, with proto tcp, port 443
```

The key is a secret carried in each customer's profile. Do not put it in code, docs or tickets.

All four modes of the 2.x wire format are supported:

| Directive | Per byte `b[i]` of each packet |
|---|---|
| `scramble xormask <str>` | `b[i] ^= str[i % len]` |
| `scramble xorptrpos` | `b[i] ^= (i+1)` |
| `scramble reverse` | keep the first byte, reverse the rest (`abcde` becomes `aedcb`) |
| `scramble obfuscate <str>` | send: xorptrpos, reverse, xorptrpos, xormask. Receive: the same steps in reverse order. |
| `scramble <str>` (one argument) | treated as `xormask <str>`, like 2.x |

An unknown method with more arguments throws `xor_scramble_error`.

## Design

1. **`openvpn/transport/xorscramble.hpp`** (new). Class `XorScramble` holds the method and the mask.
   - `maybe_parse(OptionList)` reads `scramble ...` and marks it used, so the unused-options check
     does not reject it. It returns null when the directive is absent.
   - `transform_send(Buffer&)` / `transform_recv(Buffer&)` work in place, composing three
     primitives: mask, position-XOR and reverse.
2. **`openvpn/client/cliopt.hpp`**
   - Parses the option once per profile into `ClientOptions::xor_scramble`.
   - Hands it to the UDP and TCP transport configs.
   - **Disables DCO** (kernel data-channel offload) when scramble is active: the transform runs in
     the userspace transport path, which DCO would bypass.
3. **UDP: `transport/udplink.hpp`, `transport/client/udpcli.hpp`.** The whole datagram is transformed.
   - Send copies the buffer before transforming, because callers reuse their buffer.
   - Receive transforms in place, right after `recvfrom`.
4. **TCP: `transport/tcplinkbase.hpp`, `transport/tcplinkcommon.hpp`, `transport/client/tcpcli.hpp`.**
   Only the OpenVPN packet is transformed; **the 2-byte length prefix stays plaintext**, as 2.x
   scramble servers expect.
   - On send: transform, then `prepend_size`.
   - On receive: transform after `pktstream.get()`.
   - Raw mode is never transformed.
   - The TLS-wrapped TCP link (`OPENVPN_TLS_LINK`) keeps a no-op on purpose.

## Wiring it into your client

There is nothing to do beyond building with the patched tree. Use OpenVPN 3's normal client API
(`ClientAPI::OpenVPNClient` / `ovpncli`) and pass the profile unchanged. Platform notes from our builds:

| Platform | How we embed it | Notes |
|---|---|---|
| Windows | in-process in our own service (`engine/service`) + tap-windows6 | DCO off is automatic with scramble |
| Android | `javacli` SWIG binding (`ovpncli.i`) + `VpnService` via TunBuilder | NDK, arm64-v8a / armeabi-v7a / x86_64 |
| Linux / macOS | same core, ordinary build | not limited by this patch |
| iOS / tvOS | App Store builds: AGPL conflicts with App Store terms; we use IKEv2 there instead | |

## Tests

`test/unittests/test_xorscramble.cpp` (GoogleTest, built with the upstream unit tests) has 9 tests:
- known outputs for xormask, xorptrpos, reverse and obfuscate;
- reverse leaves buffers shorter than 3 bytes unchanged;
- send then receive restores the input in every mode;
- option parsing: no directive returns nothing, a bare key means xormask, and each method keyword is read correctly.

Real proof is a connection to a 2.x scramble server with a `scramble obfuscate` profile.

## Rebasing onto newer OpenVPN 3

The hooks sit at six small, stable points: option parsing and the transport-config hand-off in `cliopt.hpp`,
the UDP send/receive, and the TCP send-before-`prepend_size` / receive-after-`pktstream.get`. If
`git apply` fails on a newer upstream, re-apply those hunks by hand at the same logical spots. Then run
the unit test and one real StealthMode connection.

## Not in this patch

`openvpn3-tap-adapter-select.patch` is a separate, Windows-only change: the engine opens only our own
TAP adapter. It is not needed for scrambling.
