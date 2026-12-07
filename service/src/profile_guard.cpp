#include "profile_guard.hpp"

#include <windows.h>

#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>
#include <vector>

namespace svpn {
namespace {

// OpenVPN directives that cause external execution or arbitrary host effects.
// If any of these appear, an unprivileged caller could run code/alter the host
// as SYSTEM — refuse the whole profile. (AC-4)
const char* kDangerous[] = {
    "up",         "down",        "route-up",     "route-pre-down",
    "ipchange",   "tls-verify",  "client-connect","client-disconnect",
    "learn-address","auth-user-pass-verify","plugin","script-security",
    "setenv-safe","up-restart",  "route-up",     "cmd",
};

std::string firstToken(const std::string& line) {
  size_t i = 0;
  while (i < line.size() && std::isspace((unsigned char)line[i])) ++i;
  size_t j = i;
  while (j < line.size() && !std::isspace((unsigned char)line[j])) ++j;
  return line.substr(i, j - i);
}

bool validId(const std::string& id) {
  if (id.empty() || id.size() > 64) return false;
  for (char c : id) {
    if (!(std::isalnum((unsigned char)c) || c == '-' || c == '_')) return false;
  }
  return true;  // no '.', '\\', '/', ':' → no traversal, no extension games
}

}  // namespace

ProfileGuard::ProfileGuard(std::wstring profile_dir) : dir_(std::move(profile_dir)) {
  if (!dir_.empty() && dir_.back() != L'\\') dir_ += L'\\';
}

ProfileResult ProfileGuard::importProfile(const std::string& id,
                                          const std::string& content) const {
  ProfileResult r;
  if (!validId(id)) {
    r.reason = "invalid profile id";
    return r;
  }
  std::string which;
  if (hasDangerousDirective(content, &which)) {
    r.reason = "profile contains forbidden directive: " + which;
    return r;
  }
  std::wstring wid(id.begin(), id.end());
  std::wstring path = dir_ + wid + L".ovpn";
  // Ensure the store dir exists, then write atomically-ish.
  CreateDirectoryW(dir_.c_str(), nullptr);
  std::ofstream f(path, std::ios::binary | std::ios::trunc);
  if (!f) {
    r.reason = "cannot write profile to store";
    return r;
  }
  f.write(content.data(), static_cast<std::streamsize>(content.size()));
  f.close();
  r.ok = true;
  return r;
}

int ProfileGuard::wipeAll() const {
  int n = 0;
  std::wstring pattern = dir_ + L"*.ovpn";
  WIN32_FIND_DATAW fd;
  HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
  if (h == INVALID_HANDLE_VALUE) return 0;
  do {
    if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
      std::wstring full = dir_ + fd.cFileName;
      if (DeleteFileW(full.c_str())) ++n;
    }
  } while (FindNextFileW(h, &fd));
  FindClose(h);
  return n;
}

bool ProfileGuard::hasDangerousDirective(const std::string& config, std::string* which) {
  std::istringstream in(config);
  std::string line;
  while (std::getline(in, line)) {
    if (!line.empty() && line.front() == '#') continue;
    if (!line.empty() && line.front() == ';') continue;
    std::string tok = firstToken(line);
    std::transform(tok.begin(), tok.end(), tok.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    for (const char* d : kDangerous) {
      if (tok == d) {
        if (which) *which = tok;
        return true;
      }
    }
  }
  return false;
}

ProfileResult ProfileGuard::resolve(const std::string& id) const {
  ProfileResult r;
  if (!validId(id)) {
    r.reason = "invalid profile id";
    return r;
  }

  std::wstring wid(id.begin(), id.end());
  std::wstring candidate = dir_ + wid + L".ovpn";

  // Canonicalize and confirm the resolved path is still inside dir_.
  wchar_t full[MAX_PATH];
  DWORD n = GetFullPathNameW(candidate.c_str(), MAX_PATH, full, nullptr);
  if (n == 0 || n >= MAX_PATH) {
    r.reason = "path resolution failed";
    return r;
  }
  std::wstring resolved(full);
  if (resolved.compare(0, dir_.size(), dir_) != 0) {
    r.reason = "profile escapes profile directory";  // traversal attempt
    return r;
  }

  std::ifstream f(resolved, std::ios::binary);
  if (!f) {
    r.reason = "profile not found";
    return r;
  }
  std::stringstream ss;
  ss << f.rdbuf();
  std::string config = ss.str();

  std::string which;
  if (hasDangerousDirective(config, &which)) {
    r.reason = "profile contains forbidden directive: " + which;
    return r;
  }

  r.ok = true;
  r.config = std::move(config);
  return r;
}

}  // namespace svpn
