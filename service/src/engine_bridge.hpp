// Opaque bridge to the OpenVPN3 engine. Exposes NO engine types, so the rest
// of the service compiles without the engine's strict include ordering.
// All ClientAPI includes live in engine_bridge.cpp (the single engine TU).
#pragma once

#include <functional>
#include <memory>
#include <string>

namespace svpn {

class EngineBridge {
 public:
  // fatal = the engine gives up (ClientAPI::Event::fatal); a non-fatal error is
  // followed by the engine's own reconnect.
  using EventCb = std::function<void(const std::string& name, bool error, bool fatal,
                                     const std::string& info)>;
  using LogCb = std::function<void(const std::string& line)>;

  EngineBridge();
  ~EngineBridge();

  // Runs the session on the calling thread; BLOCKS until the session ends or
  // stop() is called. Returns an error string (empty on clean termination).
  std::string run(const std::string& config, EventCb on_event, LogCb on_log);

  // Safe to call from another thread; unblocks run(). Idempotent. Calling it
  // before run() makes run() return "stopped before start".
  void stop();

  // 04-11: stop() from a separate, detached thread. For use inside the engine's
  // own event callback (calling into the engine from it is not allowed). Does
  // nothing if the bridge is gone by then.
  void stopAsync();

  // Assigned VPN IPv4 of the running session ("" before CONNECTED or after the
  // session ended). Safe to call from the event callback.
  std::string vpnIp4();

  // S7: the only adapter the engine may open (NetCfgInstanceId "{...}").
  // Process-wide; set before each run(). Empty restores upstream behaviour.
  static void setPreferredAdapter(const std::string& guid);

  // S1/AC-2: removes the engine's NRPT DNS rules created by process `pid`, and
  // only those (other OpenVPN-based products share the rule prefix). pid 0 is
  // refused (the engine would delete every product's rules). Never throws.
  // Returns a one-line result for the audit log.
  static std::string removeDnsRulesOfPid(unsigned long pid);

 private:
  struct Impl;
  std::shared_ptr<Impl> impl_;  // shared: a deferred stop must never outlive it
};

}  // namespace svpn
