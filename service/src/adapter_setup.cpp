#include "adapter_setup.hpp"

#include <windows.h>
#include <cfgmgr32.h>
#include <newdev.h>
#include <setupapi.h>
#include <softpub.h>
#include <wintrust.h>

#include <climits>
#include <string>

namespace svpn {
namespace {

// GUID_DEVCLASS_NET (devguid.h), spelled out to avoid the INITGUID dance.
const GUID kNetClass = {0x4d36e972, 0xe325, 0x11ce,
                        {0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18}};

// REG_MULTI_SZ: the literal's own terminator supplies the second NUL. Must
// match TAP_WIN_COMPONENT_ID — the engine only opens adapters with this id.
const wchar_t kHardwareIds[] = L"root\\tap0901\0";

// Our adapter's instance id is ROOT\STREAMVPN\nnnn. That is how we tell it apart
// from other VPNs' tap0901 adapters; unlike the friendly or connection name, the
// user cannot change it and the Net class installer does not rewrite it.
const wchar_t kRootDeviceName[] = L"STREAMVPN";
const wchar_t kInstancePrefix[] = L"ROOT\\STREAMVPN\\";

const wchar_t kConnectionName[] = L"StreamVPN";

std::string failed(const char* what, DWORD e) {
  return std::string(what) + " failed (error " + std::to_string(e) + ")";
}

DWORD verifySigned(const std::wstring& file) {
  WINTRUST_FILE_INFO fi{};
  fi.cbStruct = sizeof fi;
  fi.pcwszFilePath = file.c_str();
  WINTRUST_DATA wd{};
  wd.cbStruct = sizeof wd;
  wd.dwUIChoice = WTD_UI_NONE;
  wd.fdwRevocationChecks = WTD_REVOKE_NONE;  // installs may run offline
  wd.dwUnionChoice = WTD_CHOICE_FILE;
  wd.pFile = &fi;
  wd.dwStateAction = WTD_STATEACTION_VERIFY;
  GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
  const LONG r = WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &wd);
  wd.dwStateAction = WTD_STATEACTION_CLOSE;
  WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &wd);
  return static_cast<DWORD>(r);
}

bool isOurs(HDEVINFO set, SP_DEVINFO_DATA* dev) {
  wchar_t id[MAX_DEVICE_ID_LEN] = {};
  if (!SetupDiGetDeviceInstanceIdW(set, dev, id, MAX_DEVICE_ID_LEN, nullptr)) return false;
  return _wcsnicmp(id, kInstancePrefix, wcslen(kInstancePrefix)) == 0;
}

// Net-class device list including non-present devices; caller destroys it.
HDEVINFO allNetDevices() { return SetupDiGetClassDevsW(&kNetClass, nullptr, nullptr, 0); }

// NetSetup fills NetCfgInstanceId and the Connection key asynchronously after
// the driver install, so poll briefly.
std::wstring waitForNetCfgId(HDEVINFO set, SP_DEVINFO_DATA* dev) {
  for (int i = 0; i < 50; ++i) {
    HKEY k = SetupDiOpenDevRegKey(set, dev, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_QUERY_VALUE);
    if (k != INVALID_HANDLE_VALUE) {
      wchar_t buf[64] = {};
      DWORD size = sizeof buf - sizeof(wchar_t);
      DWORD type = 0;
      const LSTATUS r = RegQueryValueExW(k, L"NetCfgInstanceId", nullptr, &type,
                                         reinterpret_cast<BYTE*>(buf), &size);
      RegCloseKey(k);
      if (r == ERROR_SUCCESS && type == REG_SZ && buf[0]) return buf;
    }
    Sleep(100);
  }
  return {};
}

// Cosmetic: "StreamVPN" instead of "Ethernet 3" in Network Connections, which
// is what a support call will read out. Never fails the install.
void nameConnection(const std::wstring& net_cfg_id) {
  const std::wstring key =
      L"SYSTEM\\CurrentControlSet\\Control\\Network\\"
      L"{4D36E972-E325-11CE-BFC1-08002BE10318}\\" + net_cfg_id + L"\\Connection";
  for (int i = 0; i < 50; ++i) {
    // Wait until NetSetup has written its default name, so it cannot overwrite ours.
    if (RegGetValueW(HKEY_LOCAL_MACHINE, key.c_str(), L"Name", RRF_RT_REG_SZ, nullptr,
                     nullptr, nullptr) == ERROR_SUCCESS)
      break;
    Sleep(100);
  }
  RegSetKeyValueW(HKEY_LOCAL_MACHINE, key.c_str(), L"Name", REG_SZ, kConnectionName,
                  sizeof kConnectionName);
}

DWORD createAdapter(std::string& detail) {
  HDEVINFO set = SetupDiCreateDeviceInfoList(&kNetClass, nullptr);
  if (set == INVALID_HANDLE_VALUE) {
    const DWORD e = GetLastError();
    detail = failed("SetupDiCreateDeviceInfoList", e);
    return e;
  }
  SP_DEVINFO_DATA dev{};
  dev.cbSize = sizeof dev;
  DWORD e = ERROR_SUCCESS;
  bool registered = false;

  if (!SetupDiCreateDeviceInfoW(set, kRootDeviceName, &kNetClass, nullptr, nullptr,
                                DICD_GENERATE_ID, &dev)) {
    e = GetLastError();
    detail = failed("SetupDiCreateDeviceInfo", e);
  } else if (!SetupDiSetDeviceRegistryPropertyW(set, &dev, SPDRP_HARDWAREID,
                                                reinterpret_cast<const BYTE*>(kHardwareIds),
                                                sizeof kHardwareIds)) {
    e = GetLastError();
    detail = failed("set hardware id", e);
  } else if (!SetupDiCallClassInstaller(DIF_REGISTERDEVICE, set, &dev)) {
    e = GetLastError();
    detail = failed("DIF_REGISTERDEVICE", e);
  } else {
    registered = true;
    BOOL reboot = FALSE;
    // Best driver from the driver store, for this one device only.
    if (!DiInstallDevice(nullptr, set, &dev, nullptr, 0, &reboot)) {
      e = GetLastError();
      detail = failed("DiInstallDevice", e);
    } else {
      const std::wstring id = waitForNetCfgId(set, &dev);
      if (!id.empty()) nameConnection(id);
      detail = reboot ? "adapter created (reboot requested)" : "adapter created";
    }
  }

  if (e != ERROR_SUCCESS && registered) SetupDiCallClassInstaller(DIF_REMOVE, set, &dev);
  SetupDiDestroyDeviceInfoList(set);
  return e;
}

} // namespace

unsigned long installAdapter(const std::wstring& install_dir, std::string& detail) {
  const std::wstring dir = install_dir + L"\\driver\\";

  // Windows enforces kernel-driver signing on load anyway; this refuses a
  // tampered package before it ever reaches the driver store.
  if (const DWORD e = verifySigned(dir + L"tap0901.cat")) {
    detail = failed("driver catalog signature check", e);
    return e;
  }

  // pnputil /add-driver equivalent. Existing tap0901 adapters keep their driver.
  const std::wstring inf = dir + L"OemVista.inf";
  if (!SetupCopyOEMInfW(inf.c_str(), nullptr, SPOST_PATH, 0, nullptr, 0, nullptr, nullptr)) {
    const DWORD e = GetLastError();
    detail = failed("SetupCopyOEMInf", e);
    return e;
  }

  HDEVINFO set = allNetDevices();
  if (set == INVALID_HANDLE_VALUE) {
    const DWORD e = GetLastError();
    detail = failed("SetupDiGetClassDevs", e);
    return e;
  }
  SP_DEVINFO_DATA dev{};
  dev.cbSize = sizeof dev;
  bool exists = false;
  for (DWORD i = 0; SetupDiEnumDeviceInfo(set, i, &dev); ++i) {
    if (!isOurs(set, &dev)) continue;
    exists = true;
    // Upgrade path: move our adapter to the newly staged driver if it is newer.
    BOOL reboot = FALSE;
    DiInstallDevice(nullptr, set, &dev, nullptr, 0, &reboot);
  }
  SetupDiDestroyDeviceInfoList(set);

  if (exists) {
    detail = "adapter already present";
    return ERROR_SUCCESS;
  }
  return createAdapter(detail);
}

namespace {

// What exists of our adapter right now.
struct OurAdapterScan {
  bool any = false;          // at least one ROOT\STREAMVPN\* device is installed
  bool usable = false;       // a present, enabled one was found
  bool disabled = false;     // the best present one is disabled
  std::wstring guid;         // NetCfgInstanceId of the chosen present device
};

// nnnn from ROOT\STREAMVPN\nnnn (ULONG_MAX if unparsable).
unsigned long instanceNumber(HDEVINFO set, SP_DEVINFO_DATA* dev) {
  wchar_t id[MAX_DEVICE_ID_LEN] = {};
  if (!SetupDiGetDeviceInstanceIdW(set, dev, id, MAX_DEVICE_ID_LEN, nullptr)) return ULONG_MAX;
  const wchar_t* tail = id + wcslen(kInstancePrefix);
  wchar_t* end = nullptr;
  const unsigned long n = wcstoul(tail, &end, 10);
  return (end && end != tail) ? n : ULONG_MAX;
}

std::wstring readNetCfgId(HDEVINFO set, SP_DEVINFO_DATA* dev) {
  HKEY k = SetupDiOpenDevRegKey(set, dev, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_QUERY_VALUE);
  if (k == INVALID_HANDLE_VALUE) return {};
  wchar_t buf[64] = {};
  DWORD size = sizeof buf - sizeof(wchar_t);
  DWORD type = 0;
  const LSTATUS r = RegQueryValueExW(k, L"NetCfgInstanceId", nullptr, &type,
                                     reinterpret_cast<BYTE*>(buf), &size);
  RegCloseKey(k);
  return (r == ERROR_SUCCESS && type == REG_SZ) ? std::wstring(buf) : std::wstring();
}

OurAdapterScan scanOurAdapter() {
  OurAdapterScan s;
  HDEVINFO set = allNetDevices();  // includes non-present devices
  if (set == INVALID_HANDLE_VALUE) return s;
  SP_DEVINFO_DATA dev{};
  dev.cbSize = sizeof dev;
  unsigned long best = ULONG_MAX;
  for (DWORD i = 0; SetupDiEnumDeviceInfo(set, i, &dev); ++i) {
    if (!isOurs(set, &dev)) continue;
    s.any = true;
    ULONG status = 0, problem = 0;
    if (CM_Get_DevNode_Status(&status, &problem, dev.DevInst, 0) != CR_SUCCESS)
      continue;  // not present (phantom): never chosen
    const unsigned long n = instanceNumber(set, &dev);
    if (n >= best) continue;
    best = n;
    s.disabled = (status & DN_HAS_PROBLEM) && problem == CM_PROB_DISABLED;
    s.guid = s.disabled ? std::wstring() : readNetCfgId(set, &dev);
    s.usable = !s.disabled && !s.guid.empty();
  }
  SetupDiDestroyDeviceInfoList(set);
  return s;
}

// NetCfgInstanceId is a GUID string: ASCII only.
std::string narrow(const std::wstring& w) {
  std::string s;
  s.reserve(w.size());
  for (wchar_t c : w) s.push_back(static_cast<char>(c));
  return s;
}

}  // namespace

AdapterStatus ensureOurAdapter(const std::wstring& install_dir,
                               const std::function<bool()>& cancelled,
                               std::string& guid, std::string& detail) {
  guid.clear();
  OurAdapterScan s = scanOurAdapter();
  if (s.usable) {
    guid = narrow(s.guid);
    detail = "adapter ready " + guid;
    return AdapterStatus::Ready;
  }
  if (s.disabled) {
    detail = "adapter is disabled";
    return AdapterStatus::Disabled;
  }
  if (s.any) {
    // Installed but not present / no NetCfgInstanceId yet: do not create a
    // second one (no adapter sprawl). A reinstall repairs this state.
    detail = "adapter installed but not available";
    return AdapterStatus::Missing;
  }
  if (cancelled()) {
    detail = "cancelled before adapter repair";
    return AdapterStatus::Missing;
  }
  // Self-repair: one attempt. installAdapter verifies the driver catalog
  // signature before staging, and only ever creates ROOT\STREAMVPN\*.
  std::string inst;
  const unsigned long e = installAdapter(install_dir, inst);
  if (e != ERROR_SUCCESS) {
    detail = "adapter repair failed: " + inst;
    return AdapterStatus::Missing;
  }
  if (cancelled()) {
    detail = "adapter recreated (" + inst + "), connect cancelled";
    return AdapterStatus::Missing;
  }
  s = scanOurAdapter();
  if (!s.usable) {
    detail = "adapter recreated (" + inst + ") but not usable yet";
    return AdapterStatus::Missing;
  }
  guid = narrow(s.guid);
  detail = "adapter recreated " + guid + " (" + inst + ")";
  return AdapterStatus::Recreated;
}

unsigned long removeAdapter(std::string& detail) {
  HDEVINFO set = allNetDevices();
  if (set == INVALID_HANDLE_VALUE) {
    const DWORD e = GetLastError();
    detail = failed("SetupDiGetClassDevs", e);
    return e;
  }
  SP_DEVINFO_DATA dev{};
  dev.cbSize = sizeof dev;
  int removed = 0;
  int failures = 0;
  for (DWORD i = 0; SetupDiEnumDeviceInfo(set, i, &dev); ++i) {
    if (!isOurs(set, &dev)) continue;
    // DIF_REMOVE rather than DiUninstallDevice: the engine pins _WIN32_WINNT below Win7.
    if (SetupDiCallClassInstaller(DIF_REMOVE, set, &dev)) ++removed; else ++failures;
  }
  SetupDiDestroyDeviceInfoList(set);
  detail = std::to_string(removed) + " adapter(s) removed, " + std::to_string(failures) +
           " failed";
  // Never block an uninstall on adapter cleanup.
  return ERROR_SUCCESS;
}

} // namespace svpn
