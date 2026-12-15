#include "kill_switch.hpp"

#include "dns_direct.hpp"

#include <fwpmu.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <rpc.h>

#include <cstring>
#include <sstream>

namespace svpn {

namespace {

// Fixed key so support and test-kill-switch.ps1 can find our filters
// (netsh wfp show filters). Dynamic: removed with the session.
// {6B3A0F2E-8D4C-4A51-9F7E-2C1D5B8A7E43}
constexpr GUID kSubLayer = {0x6b3a0f2e, 0x8d4c, 0x4a51, {0x9f, 0x7e, 0x2c, 0x1d, 0x5b, 0x8a, 0x7e, 0x43}};
wchar_t kName[] = L"StreamVPN kill switch";

std::string hex(DWORD v) {
  std::ostringstream o;
  o << "0x" << std::hex << v;
  return o.str();
}

std::string trim(const std::string& s) {
  const auto b = s.find_first_not_of(" \t\r");
  if (b == std::string::npos) return {};
  return s.substr(b, s.find_last_not_of(" \t\r") - b + 1);
}

std::wstring widen(const std::string& s) {
  if (s.empty()) return {};
  const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
  std::wstring w(static_cast<size_t>(n), L'\0');
  MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
  return w;
}

std::string addrText(const ServerAddr& a) {
  char buf[64] = {};
  inet_ntop(a.family, a.bytes, buf, sizeof(buf));
  return buf;
}

bool parseLiteral(const std::string& host, ServerAddr& out) {
  ServerAddr a;
  if (inet_pton(AF_INET, host.c_str(), a.bytes) == 1) {
    a.family = AF_INET;
  } else if (inet_pton(AF_INET6, host.c_str(), a.bytes) == 1) {
    a.family = AF_INET6;
  } else {
    return false;
  }
  out = a;
  return true;
}

// Adds one filter; `conds` may be empty (block everything at that layer).
bool addFilter(HANDLE engine, const GUID& layer, FWP_ACTION_TYPE action, UINT8 weight,
               FWPM_FILTER_CONDITION0* conds, UINT32 n, std::string& err) {
  FWPM_FILTER0 f = {};
  f.displayData.name = kName;
  f.subLayerKey = kSubLayer;
  f.layerKey = layer;
  f.action.type = action;
  f.weight.type = FWP_UINT8;
  f.weight.uint8 = weight;
  f.filterCondition = conds;
  f.numFilterConditions = n;
  UINT64 id = 0;
  const DWORD st = FwpmFilterAdd0(engine, &f, nullptr, &id);
  if (st != ERROR_SUCCESS) {
    err = "FwpmFilterAdd0 failed " + hex(st);
    return false;
  }
  return true;
}

const GUID* kV4Layers[] = {&FWPM_LAYER_ALE_AUTH_CONNECT_V4, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4};
const GUID* kV6Layers[] = {&FWPM_LAYER_ALE_AUTH_CONNECT_V6, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6};
constexpr UINT8 kPermit = 15;  // within our sublayer, the highest matching weight wins
constexpr UINT8 kBlock = 0;

}  // namespace

bool ServerAddr::operator==(const ServerAddr& o) const {
  return family == o.family && std::memcmp(bytes, o.bytes, sizeof(bytes)) == 0;
}

bool pinRemotes(const std::string& config, std::string& out, std::vector<ServerAddr>& addrs,
                std::string& err, std::map<std::string, std::vector<ServerAddr>>& cache,
                bool blocked, const std::string& vpnAdapterGuid,
                const std::function<void(const std::string&)>& note) {
  auto say = [&](const std::string& s) {
    if (note) note(s);
  };
  std::istringstream in(config);
  std::ostringstream res;
  std::string line;
  bool anyRemote = false;
  while (std::getline(in, line)) {
    const std::string t = trim(line);
    if (t.rfind("remote ", 0) != 0 && t.rfind("remote\t", 0) != 0) {
      res << line << "\n";
      continue;
    }
    std::istringstream ts(t);
    std::string kw, host, rest, tok;
    ts >> kw >> host;
    while (ts >> tok) {
      if (tok[0] == '#' || tok[0] == ';') break;
      rest += " " + tok;
    }
    anyRemote = true;
    std::vector<ServerAddr> found;
    ServerAddr lit;
    if (parseLiteral(host, lit)) {
      found.push_back(lit);
    } else if (blocked) {
      // 04-11: the system resolver is behind the block; ask the DNS servers from
      // this process (permitted), then fall back to this session's lookups.
      std::string detail;
      if (resolveDirect(host, vpnAdapterGuid, found, detail)) {
        cache[host] = found;
        say("lookup " + host + " direct: " + std::to_string(found.size()) + " address(es) via " +
            detail);
      } else {
        say("lookup " + host + " direct: failed (" + detail + ")");
        const auto it = cache.find(host);
        if (it != cache.end()) {
          found = it->second;
          say("lookup " + host + ": cached");
        }
      }
    } else {
      ADDRINFOW hints = {};
      hints.ai_family = AF_UNSPEC;
      hints.ai_socktype = SOCK_STREAM;
      ADDRINFOW* ai = nullptr;
      if (GetAddrInfoW(widen(host).c_str(), nullptr, &hints, &ai) == 0) {
        for (ADDRINFOW* p = ai; p && found.size() < 8; p = p->ai_next) {
          ServerAddr a;
          if (p->ai_family == AF_INET) {
            a.family = AF_INET;
            std::memcpy(a.bytes, &reinterpret_cast<sockaddr_in*>(p->ai_addr)->sin_addr, 4);
          } else if (p->ai_family == AF_INET6) {
            a.family = AF_INET6;
            std::memcpy(a.bytes, &reinterpret_cast<sockaddr_in6*>(p->ai_addr)->sin6_addr, 16);
          } else {
            continue;
          }
          bool dup = false;
          for (const auto& f : found) dup = dup || f == a;
          if (!dup) found.push_back(a);
        }
        FreeAddrInfoW(ai);
      }
      if (found.empty()) {
        const auto it = cache.find(host);
        if (it != cache.end()) {
          found = it->second;  // resolver failed: reuse this session's lookup
          say("lookup " + host + ": cached");
        }
      } else {
        cache[host] = found;
      }
    }
    for (const auto& a : found) {
      res << "remote " << addrText(a) << rest << "\n";
      bool dup = false;
      for (const auto& x : addrs) dup = dup || x == a;
      if (!dup) addrs.push_back(a);
    }
  }
  if (!anyRemote || addrs.empty()) {
    err = anyRemote ? "could not find the VPN server" : "profile has no remote";
    return false;
  }
  out = res.str();
  return true;
}

KillSwitch::~KillSwitch() { disengage(); }

void KillSwitch::disengage() {
  on_ = false;
  if (engine_) {
    FwpmEngineClose0(engine_);  // dynamic session: every filter is removed
    engine_ = nullptr;
  }
  permitted_.clear();
}

bool KillSwitch::addServerPermits(const std::vector<ServerAddr>& servers, std::string& err) {
  for (const auto& s : servers) {
    bool known = false;
    for (const auto& p : permitted_) known = known || p == s;
    if (known) continue;
    FWPM_FILTER_CONDITION0 c = {};
    c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
    c.matchType = FWP_MATCH_EQUAL;
    FWP_BYTE_ARRAY16 v6 = {};
    if (s.family == AF_INET) {
      c.conditionValue.type = FWP_UINT32;
      c.conditionValue.uint32 = ntohl(*reinterpret_cast<const u_long*>(s.bytes));
      for (const GUID* l : kV4Layers)
        if (!addFilter(engine_, *l, FWP_ACTION_PERMIT, kPermit, &c, 1, err)) return false;
    } else {
      std::memcpy(v6.byteArray16, s.bytes, 16);
      c.conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
      c.conditionValue.byteArray16 = &v6;
      for (const GUID* l : kV6Layers)
        if (!addFilter(engine_, *l, FWP_ACTION_PERMIT, kPermit, &c, 1, err)) return false;
    }
    permitted_.push_back(s);
  }
  return true;
}

bool KillSwitch::engage(const std::string& adapterGuid, const std::vector<ServerAddr>& servers,
                        std::string& err) {
  if (engine_) {
    // Already blocking (a new connect in the same session): only add the new
    // server addresses, in one transaction, so there is never a gap.
    if (FwpmTransactionBegin0(engine_, 0) != ERROR_SUCCESS) {
      err = "FwpmTransactionBegin0 failed";
      return false;
    }
    const auto before = permitted_;
    if (!addServerPermits(servers, err)) {
      FwpmTransactionAbort0(engine_);
      permitted_ = before;
      return false;
    }
    if (FwpmTransactionCommit0(engine_) != ERROR_SUCCESS) {
      permitted_ = before;
      err = "FwpmTransactionCommit0 failed";
      return false;
    }
    return true;
  }

  // Adapter LUID from the GUID string ("{...}" or bare).
  std::string g = adapterGuid;
  if (!g.empty() && g.front() == '{') g = g.substr(1, g.size() - 2);
  GUID guid = {};
  if (UuidFromStringA(reinterpret_cast<RPC_CSTR>(g.data()), &guid) != RPC_S_OK) {
    err = "bad adapter GUID";
    return false;
  }
  NET_LUID luid = {};
  if (ConvertInterfaceGuidToLuid(&guid, &luid) != NO_ERROR) {
    err = "adapter not found";
    return false;
  }

  wchar_t exe[MAX_PATH] = {};
  GetModuleFileNameW(nullptr, exe, MAX_PATH);
  FWP_BYTE_BLOB* appId = nullptr;
  DWORD st = FwpmGetAppIdFromFileName0(exe, &appId);
  if (st != ERROR_SUCCESS) {
    err = "FwpmGetAppIdFromFileName0 failed " + hex(st);
    return false;
  }

  FWPM_SESSION0 session = {};
  session.flags = FWPM_SESSION_FLAG_DYNAMIC;
  session.displayData.name = kName;
  HANDLE h = nullptr;
  st = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &h);
  if (st != ERROR_SUCCESS) {
    FwpmFreeMemory0(reinterpret_cast<void**>(&appId));
    err = "FwpmEngineOpen0 failed " + hex(st);
    return false;
  }
  engine_ = h;

  bool ok = FwpmTransactionBegin0(engine_, 0) == ERROR_SUCCESS;
  if (!ok) err = "FwpmTransactionBegin0 failed";
  if (ok) {
    FWPM_SUBLAYER0 sl = {};
    sl.subLayerKey = kSubLayer;
    sl.displayData.name = kName;
    sl.weight = 0x8000;
    st = FwpmSubLayerAdd0(engine_, &sl, nullptr);
    ok = st == ERROR_SUCCESS;
    if (!ok) err = "FwpmSubLayerAdd0 failed " + hex(st);
  }

  // Shared condition values.
  FWPM_FILTER_CONDITION0 app = {};
  app.fieldKey = FWPM_CONDITION_ALE_APP_ID;
  app.matchType = FWP_MATCH_EQUAL;
  app.conditionValue.type = FWP_BYTE_BLOB_TYPE;
  app.conditionValue.byteBlob = appId;

  FWPM_FILTER_CONDITION0 itf = {};
  itf.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
  itf.matchType = FWP_MATCH_EQUAL;
  itf.conditionValue.type = FWP_UINT64;
  itf.conditionValue.uint64 = &luid.Value;

  FWPM_FILTER_CONDITION0 loop = {};
  loop.fieldKey = FWPM_CONDITION_FLAGS;
  loop.matchType = FWP_MATCH_FLAGS_ALL_SET;
  loop.conditionValue.type = FWP_UINT32;
  loop.conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;

  auto both = [&](const GUID* const* layers, FWPM_FILTER_CONDITION0* c, UINT32 n) {
    for (int i = 0; i < 2 && ok; ++i) ok = addFilter(engine_, *layers[i], FWP_ACTION_PERMIT, kPermit, c, n, err);
  };
  for (const GUID* const* layers : {kV4Layers, kV6Layers}) {
    both(layers, &app, 1);
    both(layers, &itf, 1);
    both(layers, &loop, 1);
  }

  // DHCP (v4: server port 67 / client port 68) and DHCPv6 (547 / 546), UDP.
  FWPM_FILTER_CONDITION0 udp = {};
  udp.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
  udp.matchType = FWP_MATCH_EQUAL;
  udp.conditionValue.type = FWP_UINT8;
  udp.conditionValue.uint8 = IPPROTO_UDP;
  auto dhcp = [&](const GUID* const* layers, UINT16 remote, UINT16 local) {
    FWPM_FILTER_CONDITION0 c[2] = {udp, {}};
    c[1].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
    c[1].matchType = FWP_MATCH_EQUAL;
    c[1].conditionValue.type = FWP_UINT16;
    c[1].conditionValue.uint16 = remote;
    if (ok) ok = addFilter(engine_, *layers[0], FWP_ACTION_PERMIT, kPermit, c, 2, err);
    c[1].fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
    c[1].conditionValue.uint16 = local;
    if (ok) ok = addFilter(engine_, *layers[1], FWP_ACTION_PERMIT, kPermit, c, 2, err);
  };
  dhcp(kV4Layers, 67, 68);
  dhcp(kV6Layers, 547, 546);

  // Local network: printer, router page, NAS (never the internet).
  const struct { UINT32 addr; UINT32 mask; } v4Lan[] = {
      {0x0A000000, 0xFF000000},  // 10/8
      {0xAC100000, 0xFFF00000},  // 172.16/12
      {0xC0A80000, 0xFFFF0000},  // 192.168/16
      {0xA9FE0000, 0xFFFF0000},  // 169.254/16 link-local
      {0xE0000000, 0xF0000000},  // 224/4 multicast
      {0xFFFFFFFF, 0xFFFFFFFF},  // limited broadcast
  };
  for (const auto& n : v4Lan) {
    FWP_V4_ADDR_AND_MASK m = {n.addr, n.mask};
    FWPM_FILTER_CONDITION0 c = {};
    c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
    c.matchType = FWP_MATCH_EQUAL;
    c.conditionValue.type = FWP_V4_ADDR_MASK;
    c.conditionValue.v4AddrMask = &m;
    both(kV4Layers, &c, 1);
  }
  const struct { UINT8 first; UINT8 second; UINT8 prefix; } v6Lan[] = {
      {0xfe, 0x80, 10},  // fe80::/10 link-local
      {0xfc, 0x00, 7},   // fc00::/7 unique local
      {0xff, 0x00, 8},   // ff00::/8 multicast
  };
  for (const auto& n : v6Lan) {
    FWP_V6_ADDR_AND_MASK m = {};
    m.addr[0] = n.first;
    m.addr[1] = n.second;
    m.prefixLength = n.prefix;
    FWPM_FILTER_CONDITION0 c = {};
    c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
    c.matchType = FWP_MATCH_EQUAL;
    c.conditionValue.type = FWP_V6_ADDR_MASK;
    c.conditionValue.v6AddrMask = &m;
    both(kV6Layers, &c, 1);
  }

  if (ok) ok = addServerPermits(servers, err);

  // Everything else: block, in and out, IPv4 and IPv6.
  for (const GUID* const* layers : {kV4Layers, kV6Layers})
    for (int i = 0; i < 2 && ok; ++i)
      ok = addFilter(engine_, *layers[i], FWP_ACTION_BLOCK, kBlock, nullptr, 0, err);

  FwpmFreeMemory0(reinterpret_cast<void**>(&appId));
  if (ok) {
    st = FwpmTransactionCommit0(engine_);
    ok = st == ERROR_SUCCESS;
    if (!ok) err = "FwpmTransactionCommit0 failed " + hex(st);
  } else {
    FwpmTransactionAbort0(engine_);
  }
  if (!ok) disengage();  // never a half filter set
  else on_ = true;
  return ok;
}

}  // namespace svpn
