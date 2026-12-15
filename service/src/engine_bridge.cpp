// The ONE engine translation unit. Per the engine's contract (test/ovpncli/
// cli.cpp:46), <client/ovpncli.cpp> must be the first openvpn include —
// nothing openvpn may precede it. engine_bridge.hpp pulls in no engine types,
// so this ordering is preserved.
#define OPENVPN_CORE_API_VISIBILITY_HIDDEN
#include <client/ovpncli.cpp>  // MUST be first openvpn include

// S7 guard: a pristine upstream engine compiles fine but opens the FIRST tap0901
// adapter of any product. Refuse to build against it.
// Patch: engine/patches/openvpn3-tap-adapter-select.patch
#ifndef STREAMVPN_TAP_ADAPTER_SELECT
#error "engine/openvpn3 lacks the StreamVPN adapter-select patch (engine/patches/openvpn3-tap-adapter-select.patch)"
#endif

#include "engine_bridge.hpp"

#include <windows.h>

#include <atomic>
#include <memory>
#include <mutex>
#include <thread>

#include "audit_log.hpp"  // appendBounded (size-capped log files)

namespace svpn {

namespace {
// Diagnostic: mirror every engine event/log line to <exe dir>\engine.log,
// independent of the IPC pipe, so a failed connect is fully reconstructable.
// Size-capped (AC-7): rotates at kLogRotateBytes keeping one previous file.
const std::wstring& engineLogPath() {
  static const std::wstring path = [] {
    wchar_t buf[MAX_PATH];
    DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    std::wstring p(buf, n);
    size_t slash = p.find_last_of(L'\\');
    return (slash == std::wstring::npos ? L"." : p.substr(0, slash)) + L"\\engine.log";
  }();
  return path;
}
void elog(const std::string& s) { appendBounded(engineLogPath(), s + "\n"); }

class EngineClient : public openvpn::ClientAPI::OpenVPNClient {
 public:
  EngineClient(EngineBridge::EventCb ev, EngineBridge::LogCb lg)
      : ev_(std::move(ev)), lg_(std::move(lg)) {}

  void event(const openvpn::ClientAPI::Event& e) override {
    ev_(e.name, e.error, e.fatal, e.info);
  }
  void log(const openvpn::ClientAPI::LogInfo& l) override { lg_(l.text); }
  void acc_event(
      const openvpn::ClientAPI::AppCustomControlMessageEvent&) override {}
  bool pause_on_connection_timeout() override { return false; }
  bool socket_protect(openvpn_io::detail::socket_type, std::string, bool) override {
    return true;  // Windows uses the engine's built-in tun path
  }
  void external_pki_cert_request(
      openvpn::ClientAPI::ExternalPKICertRequest& r) override {
    r.error = true;
    r.errorText = "external PKI not used";
  }
  void external_pki_sign_request(
      openvpn::ClientAPI::ExternalPKISignRequest& r) override {
    r.error = true;
    r.errorText = "external PKI not used";
  }

 private:
  EngineBridge::EventCb ev_;
  EngineBridge::LogCb lg_;
};

// Counts NRPT rule keys of `pid` in both policy locations the engine writes.
int countDnsRulesOfPid(unsigned long pid) {
  static const wchar_t* const kSubkeys[] = {
      LR"(SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig)",
      LR"(SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig)"};
  const std::wstring prefix = L"OpenVPNDNSRouting";
  const std::wstring suffix = L"-" + std::to_wstring(pid);
  int n = 0;
  for (const wchar_t* sub : kSubkeys) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_ENUMERATE_SUB_KEYS, &k) != ERROR_SUCCESS)
      continue;
    wchar_t name[256];
    for (DWORD i = 0;; ++i) {
      DWORD len = 256;
      if (RegEnumKeyExW(k, i, name, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
        break;
      const std::wstring s(name, len);
      if (s.rfind(prefix, 0) == 0 && s.size() > suffix.size() &&
          s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0)
        ++n;
    }
    RegCloseKey(k);
  }
  return n;
}

}  // namespace

struct EngineBridge::Impl {
  std::mutex m;
  std::unique_ptr<EngineClient> client;
  bool stop_requested = false;
};

EngineBridge::EngineBridge() : impl_(std::make_shared<Impl>()) {}
EngineBridge::~EngineBridge() = default;

void EngineBridge::setPreferredAdapter(const std::string& guid) {
  openvpn::TunWin::Util::streamvpn_set_preferred_tap_guid(guid);
}

std::string EngineBridge::removeDnsRulesOfPid(unsigned long pid) {
  if (pid == 0) return "refused: pid 0 would match every product's rules";
  try {
    const int before = countDnsRulesOfPid(pid);
    if (before == 0) return "none found";
    openvpn::TunWin::NRPT::delete_rules(static_cast<DWORD>(pid));
    const int after = countDnsRulesOfPid(pid);
    return std::to_string(before - after) + " removed" +
           (after ? ", " + std::to_string(after) + " could not be removed" : "");
  } catch (const std::exception& e) {
    return std::string("failed: ") + e.what();
  } catch (...) {
    return "failed: unknown error";
  }
}

std::string EngineBridge::run(const std::string& config, EventCb on_event,
                              LogCb on_log) {
  using namespace openvpn::ClientAPI;
  // Wrap caller callbacks so every event/log is also mirrored to engine.log.
  // A tun-adapter failure (TUN_*) is a LOCAL, non-transient error — retrying
  // network connections cannot fix it and would hammer the server. Stop the
  // engine so it surfaces a clean terminal error instead of reconnect-looping.
  // Track adapter presence from the engine's TAP-open trace so a TUN failure can
  // be turned into an ACTIONABLE message (the engine only ever says "cannot
  // acquire TAP handle"): an adapter was enumerated but the open failed => it's
  // held by another app; no adapter enumerated => none installed.
  auto adapterPresent = std::make_shared<std::atomic<bool>>(false);
  // weak_ptr: the deferred stop below must not keep Impl alive (the callback is
  // owned by Impl's client -> a shared_ptr here would be a cycle) and must do
  // nothing if the bridge is already gone (S5: no use-after-free).
  std::weak_ptr<Impl> weakImpl = impl_;
  EngineBridge::EventCb ev = [weakImpl, on_event, adapterPresent](
                                 const std::string& name, bool error, bool fatal,
                                 const std::string& info) {
    elog("EVENT " + std::string(error ? (fatal ? "[FATAL] " : "[ERR] ") : "") + name +
         (info.empty() ? "" : " | " + info));
    std::string outInfo = info;
    bool outFatal = fatal;
    if (error && name.rfind("TUN", 0) == 0) {
      outInfo = adapterPresent->load()
                    ? "the VPN network adapter is in use by another application"
                    : "the StreamVPN network adapter is missing";
      outFatal = true;  // we stop the engine: terminal for the session
      // stop() from a separate thread (don't call into the engine from its own
      // event callback).
      std::thread([weakImpl] {
        if (auto impl = weakImpl.lock()) {
          std::lock_guard<std::mutex> lk(impl->m);
          impl->stop_requested = true;
          if (impl->client) impl->client->stop();
        }
      }).detach();
    }
    on_event(name, error, outFatal, outInfo);
  };
  EngineBridge::LogCb lg = [on_log, adapterPresent](const std::string& line) {
    elog(line);
    // Classify a later TUN failure off the adapter ENUMERATION, NOT the
    // "Open TAP device" line — that name is EMPTY on a failed open. The engine
    // prints "TAP ADAPTERS:" then one entry per adapter: guid='{...}' index=N
    // name='...'. With the S7 filter the list holds at most our own adapter.
    if (line.find("guid='") != std::string::npos &&
        line.find("name='") != std::string::npos) {
      adapterPresent->store(true);
    } else if (line.find("TAP ADAPTERS:") != std::string::npos) {
      adapterPresent->store(false);  // header seen with no adapter listed
    }
    on_log(line);
  };
  {
    std::lock_guard<std::mutex> lk(impl_->m);
    if (impl_->stop_requested) return "stopped before start";
    impl_->client = std::make_unique<EngineClient>(std::move(ev), std::move(lg));
  }

  elog("=== run() begin ===");
  Config cfg;
  cfg.content = config;
  cfg.connTimeout = 30;  // AC-9: bounded; never hang forever in connecting
  cfg.synchronousDnsLookup = true;
  // Driver = TapWindows6 (NOT wintun). The vendored OpenVPN3 does NOT create a
  // tun adapter — it OPENS a pre-installed one. The service ensures our own
  // adapter exists and restricts the engine to it (S7) before run().
  cfg.wintun = false;
  elog(std::string("driver: cfg.wintun=") +
       (cfg.wintun ? "1 (Wintun)" : "0 (TapWindows6)") + " adapter=" +
       openvpn::TunWin::Util::streamvpn_preferred_tap_guid());
  const EvalConfig eval = impl_->client->eval_config(cfg);
  elog(std::string("eval_config error=") + (eval.error ? "1 " + eval.message : "0"));
  if (eval.error) {
    std::lock_guard<std::mutex> lk(impl_->m);
    impl_->client.reset();
    return "invalid configuration: " + eval.message;
  }

  elog("connect() ...");
  const Status st = impl_->client->connect();  // blocks until stopped/failed
  elog(std::string("connect() returned error=") + (st.error ? "1 " + st.message : "0"));
  {
    std::lock_guard<std::mutex> lk(impl_->m);
    impl_->client.reset();
  }
  return st.error ? (st.message.empty() ? st.status : st.message) : std::string();
}

void EngineBridge::stop() {
  std::lock_guard<std::mutex> lk(impl_->m);
  impl_->stop_requested = true;
  if (impl_->client) impl_->client->stop();
}

void EngineBridge::stopAsync() {
  std::weak_ptr<Impl> weakImpl = impl_;
  std::thread([weakImpl] {
    if (auto impl = weakImpl.lock()) {
      std::lock_guard<std::mutex> lk(impl->m);
      impl->stop_requested = true;
      if (impl->client) impl->client->stop();
    }
  }).detach();
}

std::string EngineBridge::vpnIp4() {
  std::lock_guard<std::mutex> lk(impl_->m);
  // The engine stores the CONNECTED event before it calls event(), so this is
  // already populated inside the CONNECTED callback.
  return impl_->client ? impl_->client->connection_info().vpnIp4 : std::string();
}

}  // namespace svpn
