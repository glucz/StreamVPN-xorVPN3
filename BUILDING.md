# Building the StreamVPN tunnel service

These are the steps used for StreamVPN Pro 26.12.11.

## Tools

- Windows 10 or 11, x64
- Visual Studio 2022 with "Desktop development with C++" (MSVC 19.42) and its
  bundled CMake (3.20 or newer)
- Git
- [vcpkg](https://github.com/microsoft/vcpkg) at commit `b216ddff25a1f432870e6c340ce79357049ef86e`

## Dependencies

vcpkg installs these from `service/vcpkg.json` (triplet `x64-windows`). The
versions below are the ones used for this release:

| Package | Version |
|---|---|
| asio | 1.32.0 |
| fmt | 12.1.0 |
| jsoncpp | 1.9.6 |
| lz4 | 1.10.0 |
| openssl | 3.6.3 |
| pkgconf | 2.5.1 |
| tap-windows6 | 9.21.2-0e30f5c |
| xxhash | 0.8.3 |

## Build

```powershell
git clone https://github.com/microsoft/vcpkg C:\vcpkg
git -C C:\vcpkg checkout b216ddff25a1f432870e6c340ce79357049ef86e
C:\vcpkg\bootstrap-vcpkg.bat

cmake -S service -B service\build -G "Visual Studio 17 2022" -A x64 `
  -DCMAKE_TOOLCHAIN_FILE=C:\vcpkg\scripts\buildsystems\vcpkg.cmake `
  -DVCPKG_TARGET_TRIPLET=x64-windows `
  "-DSTREAMVPN_VERSION=26.12.11"   # quoted: PowerShell splits it at the dots otherwise
cmake --build service\build --config Release
```

The result is `service\build\Release\streamvpn-tunnel.exe`, with the vcpkg DLLs
it needs next to it.

## Check that the patches are in

An unpatched OpenVPN 3 also compiles, but it cannot use StealthMode. With this
tree, the service log shows
`XOR scramble enabled (method=4); data channel offload disabled` when a
StealthMode profile connects. The OpenVPN 3 unit tests include
`test/unittests/test_xorscramble.cpp`.

## Run it for development

From an elevated prompt, `streamvpn-tunnel.exe --console` runs the service in
the foreground (Ctrl+C stops it cleanly). The `service\test-*.ps1` scripts drive
it over the named pipe. They need a working `.ovpn` profile of your own.
