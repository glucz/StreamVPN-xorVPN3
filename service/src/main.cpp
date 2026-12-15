// StreamVPN tunnel service.
//   --console          run in the foreground (development; Ctrl+C stops cleanly)
//   --install-adapter  installer only: stage the TAP driver + create our adapter
//   --remove-adapter   installer only: remove our adapter
//   --purge-data       installer only (full uninstall): delete logs and profiles
//   (no args)          run under the Windows Service Control Manager
//
// Security posture (see docs/TUNNEL-SERVICE.md + 04-01-AUDIT.md):
//  - elevated; unprivileged pipe clients cannot escalate (ProfileGuard)
//  - native DLLs load only from System32 / the install dir (AC-5)
//  - all control actions are audit-logged (AC-7)
//
// 04-05 (S1): a stop, upgrade or PC shutdown tears the tunnel down before the
// process exits (routes + NRPT DNS rule removed); a crashed predecessor's DNS
// rules are removed at the next start, by its recorded process id only.
#include <windows.h>

#include <atomic>
#include <mutex>
#include <string>
#include <thread>

#include "adapter_setup.hpp"
#include "audit_log.hpp"
#include "engine_bridge.hpp"
#include "pipe_server.hpp"
#include "profile_guard.hpp"

namespace {

constexpr wchar_t kServiceName[] = L"StreamVPNTunnel";
constexpr wchar_t kStateKey[] = L"SOFTWARE\\StreamVPN\\Tunnel";  // HKLM, admin/SYSTEM write only
constexpr wchar_t kLastPidValue[] = L"LastPid";
constexpr DWORD kStopWaitHintMs = 15000;   // what we promise the SCM
constexpr ULONGLONG kHardCapMs = 12000;    // what we actually allow teardown

// AC-5: refuse to load native libraries (e.g. wintun.dll) from the CWD or any
// user-writable path — only System32 and the application directory.
void hardenDllSearch() {
  SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32 |
                           LOAD_LIBRARY_SEARCH_APPLICATION_DIR);
}

std::wstring exePath() {
  wchar_t buf[MAX_PATH];
  DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
  return std::wstring(buf, n);
}

std::wstring installDir() {
  const std::wstring p = exePath();
  size_t slash = p.find_last_of(L'\\');
  return slash == std::wstring::npos ? L"." : p.substr(0, slash);
}

std::string fileVersion() {
  const std::wstring p = exePath();
  DWORD dummy = 0;
  const DWORD size = GetFileVersionInfoSizeW(p.c_str(), &dummy);
  if (!size) return "unknown";
  std::string data(size, '\0');
  if (!GetFileVersionInfoW(p.c_str(), 0, size, data.data())) return "unknown";
  VS_FIXEDFILEINFO* fi = nullptr;
  UINT len = 0;
  if (!VerQueryValueW(data.data(), L"\\", reinterpret_cast<void**>(&fi), &len) || !fi)
    return "unknown";
  return std::to_string(HIWORD(fi->dwFileVersionMS)) + "." +
         std::to_string(LOWORD(fi->dwFileVersionMS)) + "." +
         std::to_string(HIWORD(fi->dwFileVersionLS)) + "." +
         std::to_string(LOWORD(fi->dwFileVersionLS));
}

svpn::PipeServer makeServer() {
  const std::wstring dir = installDir();
  // Profiles and audit log live under the protected install/data dir.
  svpn::ProfileGuard guard(dir + L"\\profiles");
  svpn::AuditLog audit(dir);
  return svpn::PipeServer(std::move(guard), std::move(audit), dir);
}

// Installer custom actions (run by the MSI as SYSTEM). Takes nothing from the
// caller: the driver package path is fixed under the install dir.
int adapterCommand(bool install) {
  const std::wstring dir = installDir();
  std::string detail;
  const unsigned long e =
      install ? svpn::installAdapter(dir, detail) : svpn::removeAdapter(detail);
  svpn::AuditLog(dir).record(
      "installer", std::string(install ? "install-adapter" : "remove-adapter") +
                       (e ? " FAILED: " : " ok: ") + detail);
  return static_cast<int>(e);
}

// 04-09 (I2): full uninstall only (the MSI runs it as SYSTEM with the same
// condition as --remove-adapter, never during an upgrade). Deletes what the
// service wrote at runtime: logs (incl. rotations), console.out and the stored
// profiles (private keys). Only plain files directly in these two folders of the
// install dir; never recursive, never a path from the caller. Always returns 0:
// a leftover file must not fail an uninstall.
int purgeData() {
  const std::wstring dir = installDir();
  auto purge = [](const std::wstring& folder, const std::wstring& pattern) {
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((folder + L"\\" + pattern).c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
      if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
      const std::wstring p = folder + L"\\" + fd.cFileName;
      SetFileAttributesW(p.c_str(), FILE_ATTRIBUTE_NORMAL);
      DeleteFileW(p.c_str());
    } while (FindNextFileW(h, &fd));
    FindClose(h);
  };
  purge(dir, L"*.log");
  purge(dir, L"console.out");
  purge(dir + L"\\profiles", L"*");
  return 0;
}

// --- LastPid: who might have left NRPT rules behind (AC-2) ---

bool readLastPid(DWORD& pid) {
  DWORD size = sizeof pid;
  return RegGetValueW(HKEY_LOCAL_MACHINE, kStateKey, kLastPidValue, RRF_RT_REG_DWORD,
                      nullptr, &pid, &size) == ERROR_SUCCESS;
}

void writeLastPid(DWORD pid) {
  HKEY k = nullptr;
  if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, kStateKey, 0, nullptr, 0, KEY_SET_VALUE, nullptr,
                      &k, nullptr) != ERROR_SUCCESS)
    return;
  RegSetValueExW(k, kLastPidValue, 0, REG_DWORD, reinterpret_cast<const BYTE*>(&pid),
                 sizeof pid);
  RegCloseKey(k);
}

void clearLastPid() { RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, kStateKey, kLastPidValue); }

// True if `pid` is a live streamvpn-tunnel.exe (then its rules are not stale).
bool isLiveTunnelProcess(DWORD pid) {
  HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
  if (!h) return false;
  wchar_t buf[MAX_PATH];
  DWORD n = MAX_PATH;
  bool live = false;
  DWORD code = 0;
  if (GetExitCodeProcess(h, &code) && code == STILL_ACTIVE &&
      QueryFullProcessImageNameW(h, 0, buf, &n)) {
    std::wstring img(buf, n);
    const std::wstring tail = L"\\streamvpn-tunnel.exe";
    live = img.size() >= tail.size() &&
           _wcsicmp(img.c_str() + img.size() - tail.size(), tail.c_str()) == 0;
  }
  CloseHandle(h);
  return live;
}

// At start: remove the NRPT rules a crashed/killed predecessor left behind
// (identified by its recorded pid only), then record our own pid. One audit
// line reconstructs what was found and done.
void startupCleanup(svpn::AuditLog& audit, const char* mode) {
  const DWORD me = GetCurrentProcessId();
  DWORD last = 0;
  std::string lastStr = "none", result = "nothing to do";
  if (readLastPid(last)) {
    lastStr = std::to_string(last);
    if (last == 0 || last == me) {
      result = "skipped (pid " + lastStr + ")";
    } else if (isLiveTunnelProcess(last)) {
      result = "skipped (pid " + lastStr + " still running)";
    } else {
      result = svpn::EngineBridge::removeDnsRulesOfPid(last);
    }
  }
  writeLastPid(me);
  audit.record("service", std::string("start (") + mode + ") version " + fileVersion() +
                              " pid " + std::to_string(me) + "; LastPid " + lastStr +
                              "; stale DNS rules: " + result);
}

// --- SCM plumbing ---
SERVICE_STATUS_HANDLE g_ssh = nullptr;
std::mutex g_statusMutex;
DWORD g_checkpoint = 0;
HANDLE g_stopEvent = nullptr;
std::atomic<bool> g_stopRequested{false};
std::atomic<bool> g_finished{false};

void reportStatus(DWORD state, DWORD waitHint = 0) {
  std::lock_guard<std::mutex> lk(g_statusMutex);
  SERVICE_STATUS s{};
  s.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
  s.dwCurrentState = state;
  s.dwControlsAccepted =
      state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_PRESHUTDOWN : 0;
  s.dwWin32ExitCode = NO_ERROR;
  s.dwCheckPoint = (state == SERVICE_RUNNING || state == SERVICE_STOPPED) ? 0 : ++g_checkpoint;
  s.dwWaitHint = waitHint;
  SetServiceStatus(g_ssh, &s);
}

// Hard cap (audit SR-4): if teardown has not finished in kHardCapMs, remove our
// own DNS rules by our own pid and exit, so Windows shutdown is never held up.
void stopTicker() {
  const ULONGLONG start = GetTickCount64();
  while (!g_finished.load()) {
    Sleep(1000);
    if (g_finished.load()) return;
    if (GetTickCount64() - start >= kHardCapMs) {
      svpn::AuditLog audit(installDir());
      const std::string r = svpn::EngineBridge::removeDnsRulesOfPid(GetCurrentProcessId());
      audit.record("service", "WARN: teardown exceeded 12 s; forced exit; own DNS rules: " + r);
      clearLastPid();
      reportStatus(SERVICE_STOPPED);
      ExitProcess(1);
    }
    reportStatus(SERVICE_STOP_PENDING, kStopWaitHintMs);
  }
}

void requestStop() {
  if (g_stopRequested.exchange(true)) return;
  reportStatus(SERVICE_STOP_PENDING, kStopWaitHintMs);
  SetEvent(g_stopEvent);
  std::thread(stopTicker).detach();
}

DWORD WINAPI svcCtrlEx(DWORD ctl, DWORD, LPVOID, LPVOID) {
  switch (ctl) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_PRESHUTDOWN:
    case SERVICE_CONTROL_SHUTDOWN:
      // Never ExitProcess here: run() returns after the session is torn down.
      requestStop();
      return NO_ERROR;
    case SERVICE_CONTROL_INTERROGATE:
      return NO_ERROR;
    default:
      return ERROR_CALL_NOT_IMPLEMENTED;
  }
}

// Give teardown 15 s at PC shutdown instead of the system default.
void configurePreshutdown() {
  SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
  if (!scm) return;
  SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_CHANGE_CONFIG);
  if (svc) {
    SERVICE_PRESHUTDOWN_INFO info{kStopWaitHintMs};
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_PRESHUTDOWN_INFO, &info);
    CloseServiceHandle(svc);
  }
  CloseServiceHandle(scm);
}

void WINAPI svcMain(DWORD, LPWSTR*) {
  g_ssh = RegisterServiceCtrlHandlerExW(kServiceName, svcCtrlEx, nullptr);
  if (!g_ssh) return;
  reportStatus(SERVICE_START_PENDING, 10000);
  configurePreshutdown();
  {
    svpn::AuditLog audit(installDir());
    startupCleanup(audit, "service");
  }
  reportStatus(SERVICE_RUNNING);
  makeServer().run(g_stopEvent);
  g_finished = true;
  clearLastPid();
  svpn::AuditLog(installDir()).record("service", "stopped cleanly");
  reportStatus(SERVICE_STOPPED);
}

BOOL WINAPI consoleCtrl(DWORD) {
  SetEvent(g_stopEvent);
  return TRUE;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
  hardenDllSearch();

  if (argc > 1 && std::wstring(argv[1]) == L"--install-adapter") return adapterCommand(true);
  if (argc > 1 && std::wstring(argv[1]) == L"--remove-adapter") return adapterCommand(false);
  if (argc > 1 && std::wstring(argv[1]) == L"--purge-data") return purgeData();

  g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);  // manual reset
  if (!g_stopEvent) return 1;

  if (argc > 1 && std::wstring(argv[1]) == L"--console") {
    SetConsoleCtrlHandler(consoleCtrl, TRUE);
    {
      svpn::AuditLog audit(installDir());
      startupCleanup(audit, "console");
    }
    makeServer().run(g_stopEvent);
    clearLastPid();
    svpn::AuditLog(installDir()).record("service", "console stopped cleanly");
    return 0;
  }

  SERVICE_TABLE_ENTRYW table[] = {
      {const_cast<LPWSTR>(kServiceName), svcMain}, {nullptr, nullptr}};
  if (!StartServiceCtrlDispatcherW(table)) {
    // Not launched by the SCM and no --console: hint the developer.
    OutputDebugStringW(L"Run with --console for development.\n");
    return 1;
  }
  return 0;
}
