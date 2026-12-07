#pragma once

#include <windows.h>

#include <string>

#include "audit_log.hpp"
#include "profile_guard.hpp"

namespace svpn {

// Serves one client connection at a time over the named pipe (single active
// session by design; AC-8). The pipe DACL grants SYSTEM, Administrators, and
// the interactive user (the user may control their OWN tunnel but, per the
// profile guard, can never escalate to code execution as SYSTEM).
//
// 04-05: while a client is served, a spare listening instance answers any
// second client with a "busy" error, so the pipe name always has an owner (S6).
// Malformed or oversized input never ends the service (S2).
class PipeServer {
 public:
  // install_dir: the running service's own directory (adapter self-repair
  // source, S7). Never taken from a client.
  PipeServer(ProfileGuard guard, AuditLog audit, std::wstring install_dir);

  // Blocks serving connections until stopEvent is signalled; then tears the
  // session down (engine stop -> routes/DNS removed) and returns.
  void run(HANDLE stopEvent);

 private:
  void serveClient(HANDLE pipe, HANDLE stopEvent);

  ProfileGuard guard_;
  AuditLog audit_;
  std::wstring install_dir_;
};

}  // namespace svpn
