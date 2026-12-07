// AC-4 (MUST): the elevated service must never run an arbitrary, unprivileged-
// caller-supplied config. The client passes a profile ID (not a path); the
// guard resolves it ONLY within the service-controlled profile directory and
// refuses any profile carrying script/plugin/external-exec directives.
#pragma once

#include <string>

namespace svpn {

struct ProfileResult {
  bool ok = false;
  std::string reason;     // populated when !ok
  std::string config;     // the validated .ovpn text when ok
};

class ProfileGuard {
 public:
  explicit ProfileGuard(std::wstring profile_dir);

  // id must be a bare profile name (e.g. "Germany-StealthMode"); no path
  // separators, no traversal, no extension. Resolves to <dir>\<id>.ovpn,
  // canonicalizes, confirms containment, then scans for dangerous directives.
  ProfileResult resolve(const std::string& id) const;

  // Validate (id charset + no dangerous directives) and write content to
  // <dir>\<id>.ovpn (service-owned store). ok=false + reason on rejection.
  // Used by the "import" IPC command (ipc-import provisioning).
  ProfileResult importProfile(const std::string& id, const std::string& content) const;

  // Delete all stored .ovpn profiles (AC-9: wipe on sign-out — they hold the
  // user's private key). Returns count removed.
  int wipeAll() const;

  // Exposed for unit testing the directive scanner.
  static bool hasDangerousDirective(const std::string& config, std::string* which);

 private:
  std::wstring dir_;
};

} // namespace svpn
