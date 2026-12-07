// Wraps one VPN session, backed by the OpenVPN3 ClientAPI with the XOR patch
// (ENGINE_EMBEDDED) or by a stub that proves the protocol + state machine.
//
// Lifecycle rules (04-05, S4/S5):
//  - connect/disconnect are serialized by a lifecycle mutex; a running engine is
//    always stopped and joined before a new one starts.
//  - the engine object is created before the worker starts and shared with it,
//    so a stop issued right after connect is never missed and no thread can call
//    into a destroyed engine.
#pragma once

#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

#include "protocol.hpp"

namespace svpn {

class EngineBridge;

// Facts about a connected session the UI shows (tooltip, notification).
// Empty unless state is Connected. Not secrets.
struct SessionInfo {
  std::string ip4;    // assigned VPN IPv4
  std::string since;  // connect time, UTC ISO-8601 (2026-11-02T15:45:47Z)
};

class TunnelSession {
 public:
  using StatusCb =
      std::function<void(State, const std::string& msg, const SessionInfo& info)>;
  using LogCb = std::function<void(const std::string& line)>;
  // Runs on the worker before the engine starts (S7 adapter check). Polls
  // `cancelled` between slow steps. Returns false + a message to fail the connect.
  using PrepareCb =
      std::function<bool(const std::function<bool()>& cancelled, std::string& err)>;

  TunnelSession(StatusCb on_status, LogCb on_log, PrepareCb prepare = {});
  ~TunnelSession();

  // Single active session (AC-8). Returns false if already connecting/connected.
  bool connect(const std::string& config);
  void disconnect();  // idempotent; emits Disconnected
  State state() const;
  SessionInfo info() const;  // for the `status` reply

 private:
  void stopAndJoinLocked();  // caller holds life_m_
#ifdef ENGINE_EMBEDDED
  void runEngine(std::string config, std::shared_ptr<EngineBridge> bridge);
  void enterReconnecting(const std::string& why);
#else
  void runStub(std::string config);
#endif

  StatusCb on_status_;
  LogCb on_log_;
  PrepareCb prepare_;
  std::mutex life_m_;   // serializes connect/disconnect (incl. destructor)
  mutable std::mutex m_;  // guards the fields below
  State state_ = State::Disconnected;
  SessionInfo info_;  // cleared whenever state_ leaves Connected
  bool stop_ = false;
  std::shared_ptr<EngineBridge> bridge_;  // the running engine, if any
  std::thread worker_;  // touched only under life_m_
};

}  // namespace svpn
