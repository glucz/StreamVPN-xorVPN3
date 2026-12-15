// "Block Internet connection without VPN" (04-08). The service's own WFP filter
// set in a DYNAMIC session: every filter disappears when the handle closes or
// the service process ends (crash, stop, reboot), so the PC can never be left
// offline by us. Off unless the app asks for it on connect.
//
// While engaged, traffic is allowed only:
//  - through our StreamVPN adapter (the tunnel),
//  - from the service exe itself (engine transport),
//  - to the VPN server addresses resolved at connect time (pinRemotes),
//  - on loopback, DHCP/DHCPv6, and to local-network addresses (printer, router).
// Everything else, IPv4 and IPv6, in and out, is blocked.
//
// Why pinRemotes: on Windows, name lookups are sent by the DNS Client service
// (svchost), not by us. A blocked engine could not re-resolve the server during
// a reconnect, so the server names are resolved once at connect (while the
// internet is still open) and the engine gets the addresses instead. The
// profiles authenticate the server by certificate (remote-cert-tls), not name.
//
// The engine's own block-outside-dns filters live in their own sublayer and are
// never touched. Never uses routes, persistent or boot-time filters.
#pragma once

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <atomic>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace svpn {

struct ServerAddr {
  int family = AF_INET;           // AF_INET or AF_INET6
  unsigned char bytes[16] = {};   // network order
  bool operator==(const ServerAddr& o) const;
};

// Rewrites every `remote <host> [port] [proto]` line so the host is an address
// (one line per resolved address, at most 8 per host). Returns the new config
// and fills `addrs`. Hosts that are already addresses are kept. Fails (false +
// err) when no remote resolves.
// `cache` keeps the last addresses per host name for this session.
// `blocked` (04-11): the kill switch is engaged and the tunnel is down. The
// system resolver cannot be reached then (GetAddrInfoW would wait ~12 s), so
// the service asks the DNS servers itself (dns_direct.hpp, never through our
// VPN adapter `vpnAdapterGuid`), then falls back to the cache. `note` receives
// one audit line per looked-up name (host names and DNS server addresses only).
bool pinRemotes(const std::string& config, std::string& out,
                std::vector<ServerAddr>& addrs, std::string& err,
                std::map<std::string, std::vector<ServerAddr>>& cache, bool blocked = false,
                const std::string& vpnAdapterGuid = {},
                const std::function<void(const std::string&)>& note = {});

class KillSwitch {
 public:
  KillSwitch() = default;
  ~KillSwitch();  // disengages
  KillSwitch(const KillSwitch&) = delete;
  KillSwitch& operator=(const KillSwitch&) = delete;

  // Adds the filter set in one transaction (nothing on failure). When already
  // engaged, only adds permits for server addresses not seen yet, so a new
  // connect never opens a gap.
  bool engage(const std::string& adapterGuid, const std::vector<ServerAddr>& servers,
              std::string& err);
  void disengage();  // closes the dynamic session: all filters go at once
  // Safe to read from any thread (04-11: the block is engaged on the engine
  // thread at the first successful connection; the pipe thread reports it).
  bool engaged() const { return on_.load(); }

 private:
  bool addServerPermits(const std::vector<ServerAddr>& servers, std::string& err);

  HANDLE engine_ = nullptr;
  std::atomic<bool> on_{false};  // true exactly while a complete filter set is in place
  std::vector<ServerAddr> permitted_;
};

}  // namespace svpn
