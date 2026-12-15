#include "dns_direct.hpp"

#include <bcrypt.h>
#include <iphlpapi.h>

#include <chrono>
#include <cstring>

namespace svpn {

namespace {

uint16_t rd16(const unsigned char* p) { return static_cast<uint16_t>((p[0] << 8) | p[1]); }

// Skips one (possibly compressed) name starting at pos. A compression pointer
// is never followed, only checked to point backwards inside the packet, so a
// pointer loop cannot make this spin.
bool skipName(const unsigned char* buf, size_t len, size_t& pos) {
  const size_t start = pos;
  for (int labels = 0; labels < 128; ++labels) {
    if (pos >= len) return false;
    const unsigned char l = buf[pos];
    if (l == 0) {
      pos += 1;
      return true;
    }
    if ((l & 0xC0) == 0xC0) {
      if (pos + 1 >= len) return false;
      const size_t target = static_cast<size_t>(((l & 0x3F) << 8) | buf[pos + 1]);
      if (target < 12 || target >= start) return false;  // must point back, past the header
      pos += 2;
      return true;
    }
    if (l & 0xC0) return false;  // 0x40 / 0x80: reserved label types
    if (pos + 1 + l > len) return false;
    pos += 1 + l;
  }
  return false;
}

bool fillRandom(void* p, ULONG n) {
  return BCryptGenRandom(nullptr, static_cast<PUCHAR>(p), n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}

bool sameAddr(const sockaddr_storage& a, const sockaddr_storage& b) {
  if (a.ss_family != b.ss_family) return false;
  if (a.ss_family == AF_INET) {
    const auto& x = reinterpret_cast<const sockaddr_in&>(a);
    const auto& y = reinterpret_cast<const sockaddr_in&>(b);
    return x.sin_port == y.sin_port && x.sin_addr.s_addr == y.sin_addr.s_addr;
  }
  const auto& x = reinterpret_cast<const sockaddr_in6&>(a);
  const auto& y = reinterpret_cast<const sockaddr_in6&>(b);
  return x.sin6_port == y.sin6_port && std::memcmp(&x.sin6_addr, &y.sin6_addr, 16) == 0;
}

std::string addrString(const sockaddr_storage& s) {
  char buf[64] = {};
  if (s.ss_family == AF_INET)
    inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in&>(s).sin_addr, buf, sizeof buf);
  else
    inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6&>(s).sin6_addr, buf, sizeof buf);
  return buf;
}

bool iequals(const std::string& a, const std::string& b) {
  if (a.size() != b.size()) return false;
  for (size_t i = 0; i < a.size(); ++i)
    if (tolower(static_cast<unsigned char>(a[i])) != tolower(static_cast<unsigned char>(b[i])))
      return false;
  return true;
}

std::string stripBraces(std::string g) {
  if (g.size() >= 2 && g.front() == '{' && g.back() == '}') g = g.substr(1, g.size() - 2);
  return g;
}

// fec0:0:0:ffff::1..3: Windows' placeholder DNS servers when none is configured.
bool isPlaceholderV6(const sockaddr_in6& s) {
  static const unsigned char p[14] = {0xfe, 0xc0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0};
  return std::memcmp(&s.sin6_addr, p, 14) == 0;
}

std::vector<sockaddr_storage> dnsServers(const std::string& excludeGuid) {
  std::vector<sockaddr_storage> out;
  ULONG size = 16 * 1024;
  std::vector<unsigned char> mem;
  ULONG rc = ERROR_BUFFER_OVERFLOW;
  for (int i = 0; i < 3 && rc == ERROR_BUFFER_OVERFLOW; ++i) {
    mem.resize(size);
    rc = GetAdaptersAddresses(AF_UNSPEC,
                              GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                                  GAA_FLAG_SKIP_FRIENDLY_NAME | GAA_FLAG_SKIP_UNICAST,
                              nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(mem.data()), &size);
  }
  if (rc != NO_ERROR) return out;
  const std::string exclude = stripBraces(excludeGuid);
  for (auto* a = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(mem.data()); a; a = a->Next) {
    if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
    if (!exclude.empty() && a->AdapterName && iequals(stripBraces(a->AdapterName), exclude))
      continue;
    for (auto* d = a->FirstDnsServerAddress; d; d = d->Next) {
      const SOCKADDR* sa = d->Address.lpSockaddr;
      const int len = d->Address.iSockaddrLength;
      if (!sa || len <= 0 || len > static_cast<int>(sizeof(sockaddr_storage))) continue;
      if (sa->sa_family != AF_INET && sa->sa_family != AF_INET6) continue;
      sockaddr_storage s = {};
      std::memcpy(&s, sa, static_cast<size_t>(len));  // keeps sin6_scope_id (link-local)
      if (s.ss_family == AF_INET6 && isPlaceholderV6(reinterpret_cast<sockaddr_in6&>(s))) continue;
      if (s.ss_family == AF_INET)
        reinterpret_cast<sockaddr_in&>(s).sin_port = htons(53);
      else
        reinterpret_cast<sockaddr_in6&>(s).sin6_port = htons(53);
      bool dup = false;
      for (const auto& o : out) dup = dup || sameAddr(o, s);
      if (!dup) out.push_back(s);
      if (out.size() >= 3) return out;
    }
  }
  return out;
}

struct Query {
  SOCKET sock = INVALID_SOCKET;
  uint16_t id = 0;
  bool done = false;
};

void closeAll(Query* q, size_t n) {
  for (size_t i = 0; i < n; ++i)
    if (q[i].sock != INVALID_SOCKET) {
      closesocket(q[i].sock);
      q[i].sock = INVALID_SOCKET;
    }
}

}  // namespace

bool validDnsName(const std::string& hostIn) {
  std::string host = hostIn;
  if (!host.empty() && host.back() == '.') host.pop_back();
  if (host.empty() || host.size() > 253) return false;
  size_t labelStart = 0;
  for (size_t i = 0; i <= host.size(); ++i) {
    if (i == host.size() || host[i] == '.') {
      const size_t n = i - labelStart;
      if (n < 1 || n > 63) return false;
      if (host[labelStart] == '-' || host[i - 1] == '-') return false;
      labelStart = i + 1;
      continue;
    }
    const char c = host[i];
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                    c == '-';
    if (!ok) return false;
  }
  return true;
}

size_t buildDnsQuery(const std::string& hostIn, uint16_t id, uint16_t qtype,
                     unsigned char* buf, size_t cap) {
  if (!validDnsName(hostIn)) return 0;
  std::string host = hostIn;
  if (host.back() == '.') host.pop_back();
  // header 12 + name (len + 2) + qtype/qclass 4
  const size_t need = 12 + host.size() + 2 + 4;
  if (need > cap) return 0;
  size_t p = 0;
  buf[p++] = static_cast<unsigned char>(id >> 8);
  buf[p++] = static_cast<unsigned char>(id & 0xFF);
  buf[p++] = 0x01;  // RD
  buf[p++] = 0x00;
  buf[p++] = 0x00; buf[p++] = 0x01;  // QDCOUNT 1
  for (int i = 0; i < 6; ++i) buf[p++] = 0x00;  // AN/NS/AR 0
  size_t labelStart = 0;
  for (size_t i = 0; i <= host.size(); ++i) {
    if (i == host.size() || host[i] == '.') {
      const size_t n = i - labelStart;
      buf[p++] = static_cast<unsigned char>(n);
      std::memcpy(buf + p, host.data() + labelStart, n);
      p += n;
      labelStart = i + 1;
    }
  }
  buf[p++] = 0x00;
  buf[p++] = static_cast<unsigned char>(qtype >> 8);
  buf[p++] = static_cast<unsigned char>(qtype & 0xFF);
  buf[p++] = 0x00; buf[p++] = 0x01;  // IN
  return p;
}

bool parseDnsReply(const unsigned char* buf, size_t len, uint16_t id,
                   std::vector<ServerAddr>& out, std::string& why) {
  if (!buf || len < 12) { why = "short reply"; return false; }
  if (len > kDnsMaxReply) { why = "oversized reply"; return false; }
  if (rd16(buf) != id) { why = "wrong id"; return false; }
  if (!(buf[2] & 0x80)) { why = "not a response"; return false; }
  if (buf[2] & 0x02) { why = "truncated"; return false; }
  const unsigned rcode = buf[3] & 0x0F;
  if (rcode != 0) { why = "rcode " + std::to_string(rcode); return false; }
  const uint16_t qd = rd16(buf + 4), an = rd16(buf + 6);

  std::vector<ServerAddr> found;
  size_t pos = 12;
  for (uint16_t i = 0; i < qd; ++i) {
    if (!skipName(buf, len, pos) || pos + 4 > len) { why = "bad question"; return false; }
    pos += 4;
  }
  for (uint16_t i = 0; i < an; ++i) {
    if (!skipName(buf, len, pos) || pos + 10 > len) { why = "bad answer"; return false; }
    const uint16_t type = rd16(buf + pos), cls = rd16(buf + pos + 2);
    const uint16_t rdlen = rd16(buf + pos + 8);
    pos += 10;
    if (pos + rdlen > len) { why = "rdata past end"; return false; }
    if (cls == 1 && type == kDnsTypeA) {
      if (rdlen != 4) { why = "bad A length"; return false; }
      if (found.size() < kDnsMaxAddrs) {
        ServerAddr a;
        a.family = AF_INET;
        std::memcpy(a.bytes, buf + pos, 4);
        found.push_back(a);
      }
    } else if (cls == 1 && type == kDnsTypeAAAA) {
      if (rdlen != 16) { why = "bad AAAA length"; return false; }
      if (found.size() < kDnsMaxAddrs) {
        ServerAddr a;
        a.family = AF_INET6;
        std::memcpy(a.bytes, buf + pos, 16);
        found.push_back(a);
      }
    }
    pos += rdlen;
  }
  for (const auto& f : found) {
    if (out.size() >= kDnsMaxAddrs) break;
    bool dup = false;
    for (const auto& o : out) dup = dup || o == f;
    if (!dup) out.push_back(f);
  }
  return true;
}

bool resolveDirect(const std::string& host, const std::string& excludeAdapterGuid,
                   std::vector<ServerAddr>& out, std::string& detail) {
  using clock = std::chrono::steady_clock;
  if (!validDnsName(host)) { detail = "invalid name"; return false; }

  WSADATA wsa;
  if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { detail = "winsock unavailable"; return false; }
  struct WsaGuard { ~WsaGuard() { WSACleanup(); } } wsaGuard;

  const std::vector<sockaddr_storage> servers = dnsServers(excludeAdapterGuid);
  if (servers.empty()) { detail = "no DNS server"; return false; }

  const auto total = clock::now() + std::chrono::seconds(5);
  std::string lastWhy = "no answer";
  for (const auto& server : servers) {
    const auto now = clock::now();
    if (now >= total) break;
    const auto deadline = (std::min)(now + std::chrono::seconds(2), total);
    const int slen = server.ss_family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);

    Query q[2];
    const uint16_t types[2] = {kDnsTypeA, kDnsTypeAAAA};
    int sent = 0;
    for (int i = 0; i < 2; ++i) {
      if (!fillRandom(&q[i].id, sizeof q[i].id)) { closeAll(q, 2); detail = "no random source"; return false; }
      unsigned char pkt[300];
      const size_t n = buildDnsQuery(host, q[i].id, types[i], pkt, sizeof pkt);
      if (n == 0) { closeAll(q, 2); detail = "invalid name"; return false; }
      // New socket per query; the OS picks a random ephemeral source port.
      q[i].sock = socket(server.ss_family, SOCK_DGRAM, IPPROTO_UDP);
      if (q[i].sock == INVALID_SOCKET) { q[i].done = true; continue; }
      if (sendto(q[i].sock, reinterpret_cast<const char*>(pkt), static_cast<int>(n), 0,
                 reinterpret_cast<const sockaddr*>(&server), slen) == SOCKET_ERROR) {
        closesocket(q[i].sock);
        q[i].sock = INVALID_SOCKET;
        q[i].done = true;
        continue;
      }
      ++sent;
    }
    std::vector<ServerAddr> got;
    while (sent > 0 && !(q[0].done && q[1].done)) {
      const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - clock::now());
      if (left.count() <= 0) break;
      fd_set rs;
      FD_ZERO(&rs);
      for (auto& x : q)
        if (!x.done && x.sock != INVALID_SOCKET) FD_SET(x.sock, &rs);
      timeval tv{static_cast<long>(left.count() / 1000), static_cast<long>((left.count() % 1000) * 1000)};
      const int r = select(0, &rs, nullptr, nullptr, &tv);
      if (r <= 0) break;  // timeout or error
      for (auto& x : q) {
        if (x.done || x.sock == INVALID_SOCKET || !FD_ISSET(x.sock, &rs)) continue;
        unsigned char reply[kDnsMaxReply];
        sockaddr_storage from = {};
        int flen = sizeof from;
        const int n = recvfrom(x.sock, reinterpret_cast<char*>(reply), sizeof reply, 0,
                               reinterpret_cast<sockaddr*>(&from), &flen);
        if (n <= 0) {
          // An ICMP "port unreachable" (WSAECONNRESET) or an oversized datagram:
          // this query is finished for this server.
          x.done = true;
          continue;
        }
        if (!sameAddr(from, server)) continue;  // not from the server we asked: ignore
        std::string why;
        if (parseDnsReply(reply, static_cast<size_t>(n), x.id, got, why)) {
          x.done = true;
        } else if (why != "wrong id") {
          lastWhy = why;
          x.done = true;  // a real answer from this server, but unusable
        }
      }
    }
    closeAll(q, 2);
    if (!got.empty()) {
      out = got;
      detail = addrString(server);
      return true;
    }
  }
  detail = lastWhy;
  return false;
}

}  // namespace svpn
