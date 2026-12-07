// Provisioning of the dedicated StreamVPN TAP adapter (tap-windows6, tap0901).
//
// Installer-only: the MSI runs `streamvpn-tunnel.exe --install-adapter` /
// `--remove-adapter` as SYSTEM. Nothing is taken from the caller — the driver
// package is always <install>\driver\OemVista.inf. See docs/WINDOWS-INSTALLER.md.
#pragma once

#include <functional>
#include <string>

namespace svpn {

// Result of the connect-time adapter check (S7, AC-8).
enum class AdapterStatus {
  Ready,      // our adapter exists and is usable; guid filled
  Recreated,  // it was missing and has been recreated; guid filled
  Disabled,   // it exists but is disabled (user/admin action) - not overridden
  Missing,    // missing and could not be recreated (detail says why)
};

// Connect-time check, run by the service before each engine start. Finds OUR
// adapter (instance id ROOT\STREAMVPN\nnnn, present devices only, lowest nnnn
// wins). If none exists at all, recreates it once via installAdapter() from
// install_dir, which must be the running service's own directory (never a value
// from the pipe). `cancelled` is polled between steps so a disconnect or service
// stop wins. guid = NetCfgInstanceId ("{...}") for the engine's adapter filter.
AdapterStatus ensureOurAdapter(const std::wstring& install_dir,
                               const std::function<bool()>& cancelled,
                               std::string& guid, std::string& detail);

// Verifies the driver catalog signature, stages the package in the driver
// store, and creates our adapter (ROOT\STREAMVPN\nnnn) if it does not exist yet.
// Other VPNs' tap0901 adapters are never touched. Returns a Win32 error code.
unsigned long installAdapter(const std::wstring& install_dir, std::string& detail);

// Removes our adapter(s) only. The shared tap0901 driver package stays in the
// driver store because other VPNs may use it. Missing adapter is not an error.
unsigned long removeAdapter(std::string& detail);

} // namespace svpn
