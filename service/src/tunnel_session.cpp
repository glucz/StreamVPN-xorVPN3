#include "tunnel_session.hpp"

#include <chrono>
#include <ctime>
#include <iostream>

#ifdef ENGINE_EMBEDDED
#include "engine_bridge.hpp"
#endif

namespace {
void sclog(const char* m) { std::cout << "[svc/session] " << m << std::endl; }

std::string utcNowIso() {
  const std::time_t t = std::time(nullptr);
  std::tm tm{};
  gmtime_s(&tm, &t);
  char buf[32];
  std::strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tm);
  return buf;
}

#ifdef ENGINE_EMBEDDED
// Engine events that, while connected, mean the tunnel is being re-established
// (sleep/resume, network change, ping timeout). S3: never show "connected" then.
bool isReconnectEvent(const std::string& n) {
  return n == "RECONNECTING" || n == "RESOLVE" || n == "WAIT" || n == "WAIT_PROXY" ||
         n == "CONNECTING" || n == "GET_CONFIG" || n == "ASSIGN_IP" || n == "ADD_ROUTES";
}
#endif
}  // namespace

namespace svpn {

TunnelSession::TunnelSession(StatusCb on_status, LogCb on_log, PrepareCb prepare,
                             ConnectedCb on_connected)
    : on_status_(std::move(on_status)),
      on_log_(std::move(on_log)),
      prepare_(std::move(prepare)),
      on_connected_(std::move(on_connected)) {}

std::string TunnelSession::lastServer() const {
  std::lock_guard<std::mutex> lk(m_);
  return last_server_;
}

// "Contacting 1.2.3.4:443 via UDP" (engine log) -> "1.2.3.4:443 UDP".
void TunnelSession::noteServer(const std::string& line) {
  static const std::string kTag = "Contacting ";
  const size_t at = line.find(kTag);
  if (at == std::string::npos) return;
  std::string rest = line.substr(at + kTag.size());
  while (!rest.empty() && (rest.back() == '\r' || rest.back() == '\n' || rest.back() == ' '))
    rest.pop_back();
  const size_t via = rest.find(" via ");
  std::string s = via == std::string::npos ? rest : rest.substr(0, via) + " " + rest.substr(via + 5);
  if (s.empty()) return;
  if (s.size() > 96) s.resize(96);
  std::lock_guard<std::mutex> lk(m_);
  last_server_ = s;
}

TunnelSession::~TunnelSession() { disconnect(); }

State TunnelSession::state() const {
  std::lock_guard<std::mutex> lk(m_);
  return state_;
}

SessionInfo TunnelSession::info() const {
  std::lock_guard<std::mutex> lk(m_);
  return info_;
}

void TunnelSession::stopAndJoinLocked() {
  std::shared_ptr<EngineBridge> b;
  {
    std::lock_guard<std::mutex> lk(m_);
    stop_ = true;
#ifdef ENGINE_EMBEDDED
    b = bridge_;
#endif
  }
#ifdef ENGINE_EMBEDDED
  // run() blocks the worker; stop() from this thread unblocks it. If run() has
  // not started yet, it returns "stopped before start". Teardown of tun/routes/
  // NRPT happens inside the engine on stop — fail-closed (AC-6).
  if (b) {
    sclog("stop: calling engine stop()");
    b->stop();
  }
#endif
  if (worker_.joinable()) {
    sclog("stop: joining worker...");
    worker_.join();
    sclog("stop: worker joined");
  }
  std::lock_guard<std::mutex> lk(m_);
  bridge_.reset();
}

bool TunnelSession::connect(const std::string& config) {
  std::lock_guard<std::mutex> life(life_m_);
  {
    std::lock_guard<std::mutex> lk(m_);
    if (state_ == State::Connecting || state_ == State::Connected) return false;
  }
  // S4: a worker left over from an error (engine possibly still winding down)
  // is stopped and joined first — never two engines.
  stopAndJoinLocked();
#ifdef ENGINE_EMBEDDED
  auto bridge = std::make_shared<EngineBridge>();
#endif
  {
    std::lock_guard<std::mutex> lk(m_);
    state_ = State::Connecting;
    info_ = {};
    last_server_.clear();
    stop_ = false;
#ifdef ENGINE_EMBEDDED
    bridge_ = bridge;  // visible to disconnect() BEFORE the worker runs (S5)
#endif
  }
  on_status_(State::Connecting, "", {});
#ifdef ENGINE_EMBEDDED
  worker_ = std::thread(&TunnelSession::runEngine, this, config, bridge);
#else
  worker_ = std::thread(&TunnelSession::runStub, this, config);
#endif
  return true;
}

void TunnelSession::disconnect() {
  std::lock_guard<std::mutex> life(life_m_);
  sclog("disconnect: begin");
  stopAndJoinLocked();
  {
    std::lock_guard<std::mutex> lk(m_);
    state_ = State::Disconnected;
    info_ = {};
  }
  on_status_(State::Disconnected, "", {});
  sclog("disconnect: end");
}

#ifdef ENGINE_EMBEDDED
void TunnelSession::enterReconnecting(const std::string& why) {
  {
    std::lock_guard<std::mutex> lk(m_);
    if (state_ != State::Connected) return;  // once per reconnect cycle
    state_ = State::Connecting;
    info_ = {};
  }
  on_log_("reconnecting (" + why + ")");
  on_status_(State::Connecting, "reconnecting", {});
}

// Runs on the worker thread; run() blocks until the session ends or stop() is
// called from disconnect()/connect().
void TunnelSession::runEngine(std::string config, std::shared_ptr<EngineBridge> bridge) {
  // S7: make sure our own adapter exists and restrict the engine to it. Only one
  // worker runs at a time (connect() joins the previous one), so the process-wide
  // adapter preference cannot be changed under a running engine.
  if (prepare_) {
    std::string perr;
    const bool ok = prepare_(
        [this] {
          std::lock_guard<std::mutex> lk(m_);
          return stop_;
        },
        perr);
    if (!ok) {
      {
        std::lock_guard<std::mutex> lk(m_);
        if (stop_) return;  // disconnect() emits Disconnected
        state_ = State::Error;
        info_ = {};
      }
      on_status_(State::Error, perr, {});
      return;
    }
  }

  bool fatalSurfaced = false;  // a terminal error status was already emitted
  bool armFailed = false;      // 04-11: on_connected_ refused; the engine is stopping
  const std::string err = bridge->run(
      config,
      [this, &fatalSurfaced, &armFailed, &bridge](const std::string& name, bool error,
                                                  bool fatal, const std::string& info) {
        if (armFailed) {  // the error was reported once; the rest is the stop
          on_log_("EVENT: " + name + (info.empty() ? "" : " " + info));
          return;
        }
        if (error && fatal) {
          { std::lock_guard<std::mutex> lk(m_); state_ = State::Error; info_ = {}; }
          fatalSurfaced = true;
          on_status_(State::Error, name + (info.empty() ? "" : ": " + info), {});
        } else if (error) {
          // S3: non-fatal — the engine reconnects by itself.
          enterReconnecting(name + (info.empty() ? "" : ": " + info));
        } else if (name == "CONNECTED") {
          // 04-11: the kill switch arms here, before "connected" is reported.
          // If that fails the session ends with the error (never a "Protected"
          // without the protection the customer asked for).
          if (on_connected_) {
            std::string cerr;
            if (!on_connected_(cerr)) {
              { std::lock_guard<std::mutex> lk(m_); state_ = State::Error; info_ = {}; }
              fatalSurfaced = true;
              armFailed = true;
              on_status_(State::Error, cerr, {});
              on_log_("EVENT: CONNECTED, then stopped: " + cerr);
              bridge->stopAsync();  // never call into the engine from its own callback
              return;
            }
          }
          // First connect or the end of a reconnect: the IP may change, the
          // connect time is refreshed with it.
          const SessionInfo si{bridge->vpnIp4(), utcNowIso()};
          { std::lock_guard<std::mutex> lk(m_); state_ = State::Connected; info_ = si; }
          // Connect detail (server, transport, assigned IP) is audit evidence;
          // not a secret; the app ignores the connected message.
          on_status_(State::Connected, info, si);
        } else if (isReconnectEvent(name)) {
          enterReconnecting(name);
        }
        on_log_("EVENT: " + name + (info.empty() ? "" : " " + info));
      },
      [this](const std::string& line) {
        noteServer(line);
        on_log_(line);
      });

  // AC-7 fail-safe: the engine loop only returns on a fatal error, a clean
  // server-side end, or our own stop(). If the app did NOT request the stop and
  // no FATAL error was surfaced (earlier non-fatal ones do not count), emit an
  // explicit NOT-protected status so the app never keeps showing "Protected".
  bool appStopped;
  { std::lock_guard<std::mutex> lk(m_); appStopped = stop_; }
  if (appStopped) return;  // disconnect() emits Disconnected after the join
  if (!fatalSurfaced) {
    { std::lock_guard<std::mutex> lk(m_); state_ = State::Error; info_ = {}; }
    on_status_(State::Error, err.empty() ? "the VPN connection ended" : err, {});
  }
}
#else
// STUB: emits an OpenVPN-style log sequence and reaches Connected.
void TunnelSession::runStub(std::string /*config*/) {
  on_log_("OpenVPN core (service stub) starting");
  on_log_("EVENT: RESOLVE");
  for (int i = 0; i < 15; ++i) {
    {
      std::lock_guard<std::mutex> lk(m_);
      if (stop_) return;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  on_log_("EVENT: CONNECTED (stub)");
  SessionInfo si{"", utcNowIso()};
  {
    std::lock_guard<std::mutex> lk(m_);
    if (stop_) return;
    state_ = State::Connected;
    info_ = si;
  }
  on_status_(State::Connected, "", si);
}
#endif  // ENGINE_EMBEDDED

}  // namespace svpn
