#include "audit_log.hpp"

#include <windows.h>

#include <cstdio>
#include <ctime>
#include <mutex>

namespace svpn {

namespace {
// Serializes rotation against appends within the process. (Appends alone are
// atomic per WriteFile with FILE_APPEND_DATA; the rename is what needs the lock.)
std::mutex& logMutex() {
  static std::mutex m;
  return m;
}

std::wstring rotatedName(const std::wstring& path) {
  const size_t dot = path.find_last_of(L'.');
  const size_t slash = path.find_last_of(L'\\');
  if (dot == std::wstring::npos || (slash != std::wstring::npos && dot < slash))
    return path + L".1";
  return path.substr(0, dot) + L".1" + path.substr(dot);  // audit.log -> audit.1.log
}
}  // namespace

void appendBounded(const std::wstring& path, const std::string& line) {
  std::lock_guard<std::mutex> lk(logMutex());

  WIN32_FILE_ATTRIBUTE_DATA fa{};
  if (GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fa)) {
    const unsigned long long size =
        (static_cast<unsigned long long>(fa.nFileSizeHigh) << 32) | fa.nFileSizeLow;
    if (size > kLogRotateBytes)
      MoveFileExW(path.c_str(), rotatedName(path).c_str(), MOVEFILE_REPLACE_EXISTING);
  }

  // FILE_SHARE_WRITE too: lines come from the pipe main thread and the engine's
  // event thread. FILE_APPEND_DATA makes each whole-line WriteFile atomic at the
  // end of the file. FILE_SHARE_DELETE so a rotation is never blocked by a reader.
  HANDLE h = CreateFileW(path.c_str(), FILE_APPEND_DATA,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (h == INVALID_HANDLE_VALUE) {
    OutputDebugStringA(("LOG(nofile): " + line).c_str());
    return;
  }
  DWORD wrote = 0;
  WriteFile(h, line.data(), static_cast<DWORD>(line.size()), &wrote, nullptr);
  CloseHandle(h);
}

AuditLog::AuditLog(std::wstring data_dir) : path_(std::move(data_dir)) {
  if (!path_.empty() && path_.back() != L'\\') path_ += L'\\';
  path_ += L"audit.log";
}

void AuditLog::record(const std::string& client, const std::string& event) {
  SYSTEMTIME st;
  GetSystemTime(&st);
  char ts[32];
  std::snprintf(ts, sizeof ts, "%04d-%02d-%02dT%02d:%02d:%02dZ", st.wYear,
                st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
  appendBounded(path_, std::string(ts) + " [" + client + "] " + event + "\r\n");
}

} // namespace svpn
