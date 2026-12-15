#include "pipe_server.hpp"
#include "kill_switch.hpp"

#include <windows.h>
#include <sddl.h>

#include <atomic>
#include <condition_variable>
#include <deque>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>

#include <json/json.h>

#include "adapter_setup.hpp"
#include "protocol.hpp"
#include "tunnel_session.hpp"

#ifdef ENGINE_EMBEDDED
#include "engine_bridge.hpp"
#endif

namespace svpn {
namespace {

// Live console trace (visible in --console mode). Timestamped, flushed.
void clog_(const std::string& m) {
  SYSTEMTIME st;
  GetLocalTime(&st);
  char ts[16];
  std::snprintf(ts, sizeof ts, "%02d:%02d:%02d", st.wHour, st.wMinute, st.wSecond);
  std::cout << "[svc " << ts << "] " << m << std::endl;
}

// DACL: SYSTEM (full), Administrators (full), Interactive users (rw).
// No anonymous/network. Documented in docs/TUNNEL-SERVICE.md.
constexpr wchar_t kSddl[] =
    L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";

// S6: two instances — the one being served and a spare that answers "busy".
constexpr DWORD kMaxInstances = 2;
// S2: one command line may not exceed this (an import carries a profile of a
// few KiB; 256 KiB is far above any legitimate message).
constexpr size_t kMaxLineBytes = 256 * 1024;
// AC-7: outbound queue cap; beyond it log lines are dropped, never status lines.
constexpr size_t kMaxQueuedLines = 5000;

// At most one WARN line per minute for repeated CreateNamedPipe failures.
class RateLimit {
 public:
  bool allow() {
    std::lock_guard<std::mutex> lk(m_);
    const ULONGLONG now = GetTickCount64();
    if (last_ != 0 && now - last_ < 60000) {
      ++suppressed_;
      return false;
    }
    last_ = now;
    return true;
  }
  unsigned takeSuppressed() {
    std::lock_guard<std::mutex> lk(m_);
    const unsigned n = suppressed_;
    suppressed_ = 0;
    return n;
  }

 private:
  std::mutex m_;
  ULONGLONG last_ = 0;
  unsigned suppressed_ = 0;
};
RateLimit g_createWarn;

// Creates one pipe instance. FILE_FLAG_FIRST_PIPE_INSTANCE only for the very
// first one at startup (refuse to start if a squatter already owns the name).
// On failure of a later instance: retries with back-off 200 ms -> 5 s until it
// succeeds or one of the wait handles is signalled (returns INVALID then).
HANDLE createInstance(SECURITY_ATTRIBUTES* sa, bool first, AuditLog& audit,
                      HANDLE stopEvent, HANDLE altEvent = nullptr) {
  // FILE_FLAG_OVERLAPPED: a synchronous pipe handle serializes ALL I/O, so the
  // writer thread's WriteFile would block behind the main thread's pending
  // ReadFile. BYTE-type stream (not MESSAGE): the protocol is newline-delimited.
  DWORD openMode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
  if (first) openMode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
  DWORD delay = 200;
  for (;;) {
    HANDLE h = CreateNamedPipeW(kPipeName, openMode,
                                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                kMaxInstances, 65536, 65536, 0, sa);
    if (h != INVALID_HANDLE_VALUE || first) return h;
    const DWORD e = GetLastError();
    if (g_createWarn.allow()) {
      const unsigned sup = g_createWarn.takeSuppressed();
      audit.record("service", "WARN: CreateNamedPipe failed (error " + std::to_string(e) +
                                  "); retrying with back-off" +
                                  (sup ? " (" + std::to_string(sup) + " similar suppressed)" : ""));
    }
    HANDLE hs[2] = {stopEvent, altEvent};
    if (WaitForMultipleObjects(altEvent ? 2 : 1, hs, FALSE, delay) != WAIT_TIMEOUT)
      return INVALID_HANDLE_VALUE;
    delay = delay * 2 > 5000 ? 5000 : delay * 2;
  }
}

enum class Wait { Done, Failed, Interrupted };

// Overlapped ConnectNamedPipe that a stop (or other) event can interrupt.
// If the connect completes in the same instant as the interrupt, Done wins.
Wait waitConnect(HANDLE pipe, HANDLE ev, HANDLE stopEvent, HANDLE altEvent = nullptr) {
  OVERLAPPED ov{};
  ov.hEvent = ev;
  ResetEvent(ev);
  const BOOL ok = ConnectNamedPipe(pipe, &ov);
  const DWORD err = GetLastError();
  if (ok || err == ERROR_PIPE_CONNECTED) return Wait::Done;
  if (err != ERROR_IO_PENDING) return Wait::Failed;
  HANDLE hs[3] = {ev, stopEvent, altEvent};
  const DWORD w = WaitForMultipleObjects(altEvent ? 3 : 2, hs, FALSE, INFINITE);
  DWORD dummy = 0;
  if (w == WAIT_OBJECT_0)
    return GetOverlappedResult(pipe, &ov, &dummy, FALSE) ? Wait::Done : Wait::Failed;
  CancelIoEx(pipe, &ov);
  return GetOverlappedResult(pipe, &ov, &dummy, TRUE) ? Wait::Done : Wait::Interrupted;
}

// Overlapped read; > 0 bytes read, 0 = client gone / error, -1 = stop signalled.
// CRITICAL: only wait when the op is truly pending (ERROR_IO_PENDING). A
// synchronous failure queues no I/O, so its event never signals.
long ovRead(HANDLE pipe, HANDLE ev, HANDLE stopEvent, char* buf, DWORD cap) {
  OVERLAPPED ov{};
  ov.hEvent = ev;
  ResetEvent(ev);
  DWORD got = 0;
  if (ReadFile(pipe, buf, cap, &got, &ov)) return static_cast<long>(got);
  if (GetLastError() != ERROR_IO_PENDING) return 0;
  HANDLE hs[2] = {ev, stopEvent};
  const DWORD w = WaitForMultipleObjects(stopEvent ? 2 : 1, hs, FALSE, INFINITE);
  if (w != WAIT_OBJECT_0) {
    CancelIoEx(pipe, &ov);
    GetOverlappedResult(pipe, &ov, &got, TRUE);
    return -1;
  }
  if (!GetOverlappedResult(pipe, &ov, &got, FALSE)) return 0;
  return static_cast<long>(got);
}

bool ovWrite(HANDLE pipe, HANDLE ev, const char* data, DWORD len, DWORD timeoutMs = INFINITE) {
  OVERLAPPED ov{};
  ov.hEvent = ev;
  ResetEvent(ev);
  DWORD wrote = 0;
  if (!WriteFile(pipe, data, len, &wrote, &ov)) {
    if (GetLastError() != ERROR_IO_PENDING) return false;  // sync failure: do NOT wait
    if (WaitForSingleObject(ev, timeoutMs) != WAIT_OBJECT_0) {
      CancelIoEx(pipe, &ov);
      GetOverlappedResult(pipe, &ov, &wrote, TRUE);
      return false;
    }
    if (!GetOverlappedResult(pipe, &ov, &wrote, FALSE)) return false;
  }
  return wrote == len;
}

// Identify the caller WITHOUT ImpersonateNamedPipeClient — impersonation on a
// byte pipe consumes/interferes with the client's first write (it was eating
// the first command). Resolve the SID via the client PID's process token.
std::string callerIdentity(HANDLE pipe) {
  ULONG pid = 0;
  GetNamedPipeClientProcessId(pipe, &pid);
  std::string who = "PID=" + std::to_string(pid);
  HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
  if (proc) {
    HANDLE tok = nullptr;
    if (OpenProcessToken(proc, TOKEN_QUERY, &tok)) {
      DWORD len = 0;
      GetTokenInformation(tok, TokenUser, nullptr, 0, &len);
      if (len) {
        std::unique_ptr<BYTE[]> buf(new BYTE[len]);
        if (GetTokenInformation(tok, TokenUser, buf.get(), len, &len)) {
          auto* tu = reinterpret_cast<TOKEN_USER*>(buf.get());
          LPWSTR s = nullptr;
          if (ConvertSidToStringSidW(tu->User.Sid, &s)) {
            std::wstring ws(s);
            who = "SID=" + std::string(ws.begin(), ws.end()) +
                  " PID=" + std::to_string(pid);
            LocalFree(s);
          }
        }
      }
      CloseHandle(tok);
    }
    CloseHandle(proc);
  }
  return who;
}

// Outgoing-message pump: engine event/log callbacks fire on the engine's
// thread and MUST NOT block on pipe I/O. Callbacks enqueue; a dedicated writer
// thread drains to the pipe. Bounded (AC-7): log lines beyond the cap are
// dropped (and counted); status/ack lines are always accepted.
class OutQueue {
 public:
  void push(std::string line, bool droppable = false) {
    {
      std::lock_guard<std::mutex> lk(m_);
      if (closed_) return;
      if (droppable && q_.size() >= kMaxQueuedLines) {
        ++dropped_;
        return;
      }
      q_.push_back(std::move(line) + "\n");
    }
    cv_.notify_one();
  }
  // Returns false when closed and drained.
  bool pop(std::string& out) {
    std::unique_lock<std::mutex> lk(m_);
    cv_.wait(lk, [&] { return closed_ || !q_.empty(); });
    if (q_.empty()) return false;
    out = std::move(q_.front());
    q_.pop_front();
    return true;
  }
  void close() {
    {
      std::lock_guard<std::mutex> lk(m_);
      closed_ = true;
    }
    cv_.notify_all();
  }
  unsigned long dropped() {
    std::lock_guard<std::mutex> lk(m_);
    return dropped_;
  }

 private:
  std::mutex m_;
  std::condition_variable cv_;
  std::deque<std::string> q_;
  bool closed_ = false;
  unsigned long dropped_ = 0;
};

std::string writeJson(const Json::Value& v) {
  Json::StreamWriterBuilder b;
  b["indentation"] = "";
  return Json::writeString(b, v);
}

// `ip`/`since` are additive optional fields (protocol stays v:1): present only
// while connected; older apps ignore them.
// `blocking` (04-08): true while the kill switch blocks non-VPN traffic.
std::string statusJson(State st, const std::string& msg,
                       const SessionInfo& info = {}, bool blocking = false) {
  Json::Value v;
  v["event"] = "status";
  v["value"] = to_string(st);
  if (!msg.empty()) v["message"] = msg;
  if (blocking) v["blocking"] = true;
  if (st == State::Connected) {
    if (!info.ip4.empty()) v["ip"] = info.ip4;
    if (!info.since.empty()) v["since"] = info.since;
  }
  return writeJson(v);
}

std::string logJson(const std::string& line) {
  Json::Value v;
  v["event"] = "log";
  v["line"] = line;
  return writeJson(v);
}

std::string errorJson(const std::string& msg, bool blocking = false) {
  Json::Value v;
  v["event"] = "status";
  v["value"] = "error";
  v["message"] = msg;
  if (blocking) v["blocking"] = true;
  return writeJson(v);
}

// Optional bool field: absent -> false, present but not a bool -> throws.
bool boolField(const Json::Value& cmd, const char* name) {
  if (!cmd.isMember(name)) return false;
  const Json::Value& f = cmd[name];
  if (!f.isBool()) throw std::invalid_argument(std::string("field not a bool: ") + name);
  return f.asBool();
}

// Distinct ack for `import` — NOT a status.
std::string importedJson(const std::string& id) {
  Json::Value v;
  v["event"] = "imported";
  v["id"] = id;
  return writeJson(v);
}

// Optional string field: absent -> "", present but not a string -> throws
// (caught per message -> "malformed message").
std::string strField(const Json::Value& cmd, const char* name) {
  if (!cmd.isMember(name)) return {};
  const Json::Value& f = cmd[name];
  if (!f.isString()) throw std::invalid_argument(std::string("field not a string: ") + name);
  return f.asString();
}

// S6: while a client is being served, this thread owns the spare pipe instance
// and answers every other client with a "busy" error, so the pipe name is never
// free for another process. finish() hands the (idle, listening-capable)
// instance back to the main loop as its next listening instance.
class SpareListener {
 public:
  SpareListener(SECURITY_ATTRIBUTES* sa, AuditLog& audit, HANDLE stopEvent)
      : sa_(sa), audit_(audit), stop_(stopEvent) {
    done_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    ev_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    th_ = std::thread([this] { loop(); });
  }
  ~SpareListener() { finish(); }

  // Stops answering; returns the spare instance (INVALID_HANDLE_VALUE if none).
  HANDLE finish() {
    if (th_.joinable()) {
      SetEvent(done_);
      th_.join();
    }
    if (done_) { CloseHandle(done_); done_ = nullptr; }
    if (ev_) { CloseHandle(ev_); ev_ = nullptr; }
    HANDLE h = pipe_;
    pipe_ = INVALID_HANDLE_VALUE;
    if (h != INVALID_HANDLE_VALUE) DisconnectNamedPipe(h);  // idle -> ready to listen
    return h;
  }

 private:
  void loop() {
    if (!done_ || !ev_) return;
    for (;;) {
      if (pipe_ == INVALID_HANDLE_VALUE) {
        pipe_ = createInstance(sa_, false, audit_, stop_, done_);
        if (pipe_ == INVALID_HANDLE_VALUE) return;  // stop/done while retrying
      }
      const Wait w = waitConnect(pipe_, ev_, stop_, done_);
      if (w == Wait::Failed) {
        DisconnectNamedPipe(pipe_);
        continue;
      }
      if (w == Wait::Done) rejectBusy();
      if (WaitForSingleObject(done_, 0) == WAIT_OBJECT_0 ||
          WaitForSingleObject(stop_, 0) == WAIT_OBJECT_0)
        return;
    }
  }

  // Deliver the busy line, give the client up to 2 s to read it and close, then
  // reset the instance for the next listen.
  void rejectBusy() {
    const std::string who = callerIdentity(pipe_);
    const std::string line = errorJson("busy") + "\n";
    ovWrite(pipe_, ev_, line.data(), static_cast<DWORD>(line.size()), 2000);
    char sink[256];
    const ULONGLONG until = GetTickCount64() + 2000;
    while (GetTickCount64() < until) {
      OVERLAPPED ov{};
      ov.hEvent = ev_;
      ResetEvent(ev_);
      DWORD got = 0;
      if (ReadFile(pipe_, sink, sizeof sink, &got, &ov)) continue;
      if (GetLastError() != ERROR_IO_PENDING) break;  // client closed
      if (WaitForSingleObject(ev_, 2000) != WAIT_OBJECT_0) {
        CancelIoEx(pipe_, &ov);
        GetOverlappedResult(pipe_, &ov, &got, TRUE);
        break;
      }
      if (!GetOverlappedResult(pipe_, &ov, &got, FALSE)) break;
    }
    DisconnectNamedPipe(pipe_);
    audit_.record(who, "rejected: busy (another client is being served)");
  }

  SECURITY_ATTRIBUTES* sa_;
  AuditLog& audit_;
  HANDLE stop_;
  HANDLE done_ = nullptr;
  HANDLE ev_ = nullptr;
  HANDLE pipe_ = INVALID_HANDLE_VALUE;
  std::thread th_;
};

}  // namespace

PipeServer::PipeServer(ProfileGuard guard, AuditLog audit, std::wstring install_dir)
    : guard_(std::move(guard)), audit_(std::move(audit)), install_dir_(std::move(install_dir)) {}

void PipeServer::run(HANDLE stopEvent) {
  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof sa;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
          kSddl, SDDL_REVISION_1, &sa.lpSecurityDescriptor, nullptr)) {
    audit_.record("service", "FATAL: failed to build pipe DACL");
    return;
  }

  // AC-5: be the pipe's first owner at startup so a squatter can't pre-own it.
  HANDLE listening = createInstance(&sa, true, audit_, stopEvent);
  if (listening == INVALID_HANDLE_VALUE) {
    audit_.record("service", "FATAL: pipe already exists at startup (squatter?)");
    LocalFree(sa.lpSecurityDescriptor);
    return;
  }
  clog_("service started; waiting for clients on \\\\.\\pipe\\StreamVPNTunnel");

  HANDLE connectEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  while (connectEvent) {
    clog_("awaiting client...");
    const Wait w = waitConnect(listening, connectEvent, stopEvent);
    if (w == Wait::Interrupted) break;
    if (w == Wait::Failed) {
      DisconnectNamedPipe(listening);  // reuse the same instance
      if (WaitForSingleObject(stopEvent, 50) == WAIT_OBJECT_0) break;
      continue;
    }

    // Connected. Hand the name to a spare instance BEFORE serving, so it always
    // has an owner, then serve this client.
    HANDLE pipe = listening;
    listening = INVALID_HANDLE_VALUE;
    SpareListener spare(&sa, audit_, stopEvent);
    try {
      serveClient(pipe, stopEvent);
    } catch (const std::exception& e) {
      audit_.record("service", std::string("ERROR: client handling failed: ") + e.what());
    } catch (...) {
      audit_.record("service", "ERROR: client handling failed (unknown exception)");
    }
    listening = spare.finish();
    // Our served instance still owns the name until it is closed below.
    if (listening == INVALID_HANDLE_VALUE &&
        WaitForSingleObject(stopEvent, 0) != WAIT_OBJECT_0)
      listening = createInstance(&sa, false, audit_, stopEvent);
    DisconnectNamedPipe(pipe);
    CloseHandle(pipe);
    clog_("pipe instance closed; looping for next client");
    if (listening == INVALID_HANDLE_VALUE ||
        WaitForSingleObject(stopEvent, 0) == WAIT_OBJECT_0)
      break;
  }

  if (listening != INVALID_HANDLE_VALUE) CloseHandle(listening);
  if (connectEvent) CloseHandle(connectEvent);
  LocalFree(sa.lpSecurityDescriptor);
  clog_("pipe server stopped");
}

void PipeServer::serveClient(HANDLE pipe, HANDLE stopEvent) {
  const std::string who = callerIdentity(pipe);
  audit_.record(who, "pipe connected");
  clog_("CLIENT CONNECTED: " + who);

  struct Events {
    HANDLE read = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE write = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    ~Events() {
      if (read) CloseHandle(read);
      if (write) CloseHandle(write);
    }
  } evs;
  if (!evs.read || !evs.write) {
    audit_.record(who, "ERROR: cannot create pipe events");
    return;
  }

  OutQueue outq;
  std::thread writer([&] {
    std::string line;
    while (outq.pop(line)) {
      if (!ovWrite(pipe, evs.write, line.data(), static_cast<DWORD>(line.size())))
        break;  // client gone; stop writing
    }
  });
  // Joins the writer on every exit path (normal, stop, exception). CancelIoEx
  // releases a write blocked on a client that stopped reading.
  struct WriterJoin {
    OutQueue& q;
    std::thread& t;
    HANDLE p;
    ~WriterJoin() {
      q.close();
      CancelIoEx(p, nullptr);
      if (t.joinable()) t.join();
    }
  } writerJoin{outq, writer, pipe};

  // S7: before each engine start, make sure our own adapter exists (recreate it
  // once if another product's uninstaller removed it) and restrict the engine to
  // it. Runs on the session worker, never on this pipe thread.
  const std::wstring installDir = install_dir_;
  AuditLog& audit = audit_;

  // 04-08 kill switch. Declared before the session, so it is destroyed AFTER
  // the session (engine stopped first, then the block lifted). Lifted on
  // disconnect / wipe / client gone.
  // 04-11: ARMED only at the first successful connection of the session (owner
  // rule): a failed first attempt never blocks. Armed == engaged; it stays
  // through drops and server changes until one of the lift paths. Engaged on
  // the worker (engine thread, at CONNECTED); prepare only adds permits for a
  // new server while already engaged. The pipe thread changes it only after the
  // worker has been joined (session.disconnect) or before it starts, and reads
  // engaged() (atomic) at any time.
  KillSwitch killSwitch;
  bool ksWanted = false;
  std::vector<ServerAddr> ksServers;
  std::map<std::string, std::vector<ServerAddr>> ksLookups;  // per host, this session
  std::mutex ksGuidM;
  std::string ksGuid;  // our adapter, from the last prepare (worker writes, pipe reads)

  TunnelSession::PrepareCb prepare =
      [installDir, &audit, who, &killSwitch, &ksWanted, &ksServers, &ksGuidM, &ksGuid](
          const std::function<bool()>& cancelled, std::string& err) {
        std::string guid, detail;
        const AdapterStatus st = ensureOurAdapter(installDir, cancelled, guid, detail);
        switch (st) {
          case AdapterStatus::Ready:
            break;
          case AdapterStatus::Recreated:
            audit.record(who, "adapter self-repair: " + detail);
            break;
          case AdapterStatus::Disabled:
            audit.record(who, "connect failed: " + detail);
            err = "adapter disabled";
            return false;
          case AdapterStatus::Missing:
            audit.record(who, "connect failed: " + detail);
            err = "adapter missing";
            return false;
        }
#ifdef ENGINE_EMBEDDED
        EngineBridge::setPreferredAdapter(guid);
#endif
        {
          std::lock_guard<std::mutex> lk(ksGuidM);
          ksGuid = guid;
        }
        if (ksWanted) {
          // 04-11: a fresh session is NOT blocked here (it arms at the first
          // CONNECTED). An armed session changing servers keeps the block and
          // only permits the new server's addresses, with no gap.
          if (killSwitch.engaged()) {
            std::string kerr;
            if (!killSwitch.engage(guid, ksServers, kerr)) {
              audit.record(who, "kill switch FAILED: " + kerr);
              err = "kill switch failed";
              return false;
            }
          }
        } else if (killSwitch.engaged()) {
          killSwitch.disengage();
          audit.record(who, "kill switch off (setting turned off)");
        }
        return true;
      };

  // 04-11: arming. Runs on the engine thread at every CONNECTED, before the
  // status is queued, so the "connected" line already carries blocking: true.
  // One WFP transaction, nothing slow (keeps the engine's timing intact).
  TunnelSession::ConnectedCb armOnConnected =
      [&audit, who, &killSwitch, &ksWanted, &ksServers, &ksGuidM, &ksGuid](std::string& err) {
        if (!ksWanted || killSwitch.engaged()) return true;  // off, or armed already
        std::string guid;
        {
          std::lock_guard<std::mutex> lk(ksGuidM);
          guid = ksGuid;
        }
        std::string kerr;
        if (!killSwitch.engage(guid, ksServers, kerr)) {
          audit.record(who, "kill switch FAILED: " + kerr);
          err = "kill switch failed";
          return false;
        }
        audit.record(who, "kill switch on (first connection)");
        return true;
      };

  // Set right after construction; the status callback only reads it (the
  // session cannot be named inside its own initializer).
  std::atomic<TunnelSession*> sessionPtr{nullptr};
  TunnelSession session(
      [&](State st, const std::string& m, const SessionInfo& info) {
        outq.push(statusJson(st, m, info, killSwitch.engaged()));
        // Audit evidence (no secrets): session start with server/transport and
        // terminal errors with reason, for post-incident reconstruction.
        if (st == State::Connected)
          audit_.record(who, "session connected: " + m);
        else if (st == State::Error) {
          // 04-11 (AC-6): name the server address the engine was contacting.
          // Audit only; the app gets the unchanged message (it maps it to text).
          TunnelSession* const sp = sessionPtr.load();
          const std::string srv = sp ? sp->lastServer() : std::string();
          audit_.record(who, "session error: " + m + (srv.empty() ? "" : " (server " + srv + ")"));
        }
        else if (st == State::Connecting && m == "reconnecting")
          audit_.record(who, "session reconnecting");
      },
      [&](const std::string& l) { outq.push(logJson(l), /*droppable=*/true); },
      prepare, armOnConnected);
  sessionPtr = &session;

  // Handles one command line. Any exception (bad JSON types, etc.) is answered
  // with "malformed message" by the caller; the service keeps running (S2).
  auto handle = [&](const std::string& msg) {
    Json::Value cmd;
    Json::CharReaderBuilder rb;
    std::string errs;
    std::unique_ptr<Json::CharReader> rd(rb.newCharReader());
    if (!rd->parse(msg.data(), msg.data() + msg.size(), &cmd, &errs) || !cmd.isObject()) {
      outq.push(errorJson("malformed message"));
      return;
    }
    if (!cmd.isMember("v") || !cmd["v"].isInt() || cmd["v"].asInt() != kProtocolVersion) {
      outq.push(errorJson("unsupported protocol version"));
      audit_.record(who, "rejected: bad protocol version");
      return;
    }
    const std::string c = strField(cmd, "cmd");
    clog_("cmd received: " + c);
    if (c == "connect") {
      const std::string id = strField(cmd, "id");
      ProfileResult pr = guard_.resolve(id);
      if (!pr.ok) {
        outq.push(errorJson(pr.reason));
        audit_.record(who, "connect REJECTED id=" + id + " (" + pr.reason + ")");
        return;
      }
      // 04-08: with the kill switch the server names are resolved now and the
      // engine gets the addresses (kill_switch.hpp), so a reconnect under the
      // block never needs the system resolver.
      // 04-11: when already blocked (armed session, tunnel down) the service
      // asks the DNS servers itself (dns_direct.hpp) instead of the blocked
      // system resolver.
      std::string config = pr.config;
      ksWanted = boolField(cmd, "killSwitch");
      if (ksWanted) {
        std::vector<ServerAddr> addrs;
        std::string perr;
        const bool blocked = killSwitch.engaged();
        std::string guid;
        {
          std::lock_guard<std::mutex> lk(ksGuidM);
          guid = ksGuid;
        }
        if (!pinRemotes(pr.config, config, addrs, perr, ksLookups, blocked, guid,
                        [&](const std::string& s) { audit_.record(who, s); })) {
          // Nothing found, not even in this session's lookups: the customer
          // turns the internet back on first (the app shows the button).
          outq.push(errorJson(blocked ? "kill switch blocks lookup" : perr, blocked));
          audit_.record(who, "connect failed id=" + id + " (" + perr + ")");
          return;
        }
        ksServers = addrs;
      }
      if (!session.connect(config)) {
        outq.push(errorJson("a session is already active", killSwitch.engaged()));
        audit_.record(who, "connect rejected: session active");
      } else {
        audit_.record(who, std::string("connect id=") + id + (ksWanted ? " (kill switch)" : ""));
      }
    } else if (c == "import") {
      // ipc-import provisioning: validate + store profile in service dir.
      const std::string id = strField(cmd, "id");
      const std::string content = strField(cmd, "content");
      ProfileResult pr = guard_.importProfile(id, content);
      if (!pr.ok) {
        outq.push(errorJson(pr.reason));
        audit_.record(who, "import REJECTED id=" + id + " (" + pr.reason + ")");
      } else {
        outq.push(importedJson(id));  // distinct ack (not a status)
        audit_.record(who, "import id=" + id);
      }
    } else if (c == "wipe") {
      // AC-9: remove stored profiles (sign-out). Disconnect first.
      session.disconnect();
      if (killSwitch.engaged()) {
        killSwitch.disengage();
        audit_.record(who, "kill switch off (sign-out)");
      }
      ksLookups.clear();
      const int n = guard_.wipeAll();
      outq.push(statusJson(State::Disconnected, ""));
      audit_.record(who, "wipe profiles (" + std::to_string(n) + ")");
    } else if (c == "disconnect") {
      // `switching` (04-08): the app is changing servers on this pipe and sends
      // connect next; the block stays up so nothing leaks in between.
      const bool switching = boolField(cmd, "switching");
      session.disconnect();
      if (killSwitch.engaged() && !switching) {
        killSwitch.disengage();
        audit_.record(who, "kill switch off (disconnect)");
        outq.push(statusJson(State::Disconnected, ""));  // tells the app the block is gone
      }
      if (!switching) ksLookups.clear();  // 04-11: the next connect is a new, unarmed session
      audit_.record(who, switching ? "disconnect (switching server)" : "disconnect");
    } else if (c == "status") {
      outq.push(statusJson(session.state(), "", session.info(), killSwitch.engaged()));
    } else {
      outq.push(errorJson("unknown command"));
    }
  };

  // Read newline-delimited commands (overlapped; interruptible by stop).
  std::string buf;
  char chunk[4096];
  bool stopped = false;
  bool tooLarge = false;
  for (;;) {
    const long got = ovRead(pipe, evs.read, stopEvent, chunk, sizeof chunk);
    if (got < 0) { stopped = true; break; }
    if (got == 0) break;
    buf.append(chunk, static_cast<size_t>(got));
    size_t nl;
    while ((nl = buf.find('\n')) != std::string::npos) {
      std::string msg = buf.substr(0, nl);
      buf.erase(0, nl + 1);
      if (!msg.empty() && msg.back() == '\r') msg.pop_back();
      if (msg.empty()) continue;
      try {
        handle(msg);
      } catch (const std::exception& e) {
        outq.push(errorJson("malformed message"));
        audit_.record(who, std::string("rejected: malformed message (") + e.what() + ")");
      }
    }
    if (buf.size() > kMaxLineBytes) {  // S2: no newline within the cap
      tooLarge = true;
      break;
    }
  }

  if (tooLarge) {
    outq.push(errorJson("message too large"));
    audit_.record(who, "rejected: message too large; client closed");
  }
  clog_(stopped ? "service stopping; tearing down session..."
                : "client read loop ended; tearing down session...");
  session.disconnect();  // fail-closed when the client goes away / service stops (AC-6)
  if (killSwitch.engaged()) {
    // The app is gone (exit, crash, killed): never leave the PC blocked (owner rule).
    killSwitch.disengage();
    audit_.record(who, stopped ? "kill switch off (service stopping)" : "kill switch off (app gone)");
  }
  clog_("session torn down");
  if (const unsigned long d = outq.dropped())
    audit_.record(who, "log lines dropped (queue cap): " + std::to_string(d));
  if (tooLarge) Sleep(100);  // let the writer deliver the error line
  audit_.record(who, stopped ? "pipe closed: service stopping" : "pipe disconnected");
}

}  // namespace svpn
