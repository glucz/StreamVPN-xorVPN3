// AC-7: append-only audit log of who controlled the elevated tunnel.
#pragma once

#include <string>

namespace svpn {

// Size cap for every log file the service writes (audit.log, engine.log).
// Tests build with -DSVPN_LOG_ROTATE_BYTES=<small> to prove rotation quickly.
#ifndef SVPN_LOG_ROTATE_BYTES
#define SVPN_LOG_ROTATE_BYTES (5ull * 1024 * 1024)
#endif
constexpr unsigned long long kLogRotateBytes = SVPN_LOG_ROTATE_BYTES;

// Appends one line (caller supplies the line ending) to `path`. When the file
// is larger than kLogRotateBytes it is first renamed to <name>.1.log (replacing
// an older one), so each log keeps at most one previous file. Thread-safe within
// the process; never throws; falls back to OutputDebugString on failure.
void appendBounded(const std::wstring& path, const std::string& line);

class AuditLog {
 public:
  // Logs to <data_dir>\audit.log; falls back to OutputDebugString on failure.
  explicit AuditLog(std::wstring data_dir);

  // client = "SID=... PID=..." (caller identity), event = command/outcome.
  void record(const std::string& client, const std::string& event);

 private:
  std::wstring path_;
};

} // namespace svpn
