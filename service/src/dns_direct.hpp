// Direct DNS lookup of a VPN server name from the service process (04-11).
//
// Why: while the kill switch blocks, the system resolver cannot be used. Name
// lookups are sent by the DNS Client service (svchost), which the block stops,
// so GetAddrInfoW waits ~12 s and fails. The block does permit this process
// (the engine transport runs in it), so the service asks the PC's DNS servers
// itself: plain UDP A/AAAA queries, nothing else. Other applications' lookups
// stay blocked (no DNS leak).
//
// This runs as SYSTEM and reads network input. Every parser step is bounds-
// checked; anything out of range rejects the whole reply. The server identity
// does not depend on this answer (profiles authenticate the server by
// certificate), so a spoofed answer can only make the connect fail.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "kill_switch.hpp"  // ServerAddr

namespace svpn {

constexpr uint16_t kDnsTypeA = 1;
constexpr uint16_t kDnsTypeAAAA = 28;
constexpr size_t kDnsMaxReply = 512;
constexpr size_t kDnsMaxAddrs = 8;

// True for a plain DNS host name: labels of 1-63 letters/digits/hyphens (no
// leading or trailing hyphen), total length <= 253. One trailing dot allowed.
bool validDnsName(const std::string& host);

// Writes a recursive query for `host` into buf. Returns the length, or 0 when
// the name is invalid or does not fit `cap`.
size_t buildDnsQuery(const std::string& host, uint16_t id, uint16_t qtype,
                     unsigned char* buf, size_t cap);

// Parses one reply. Returns false (and `why`) for anything malformed, a wrong
// id, not a response, truncated (TC) or RCODE != 0. On success appends the A
// and AAAA addresses of class IN to `out` (at most kDnsMaxAddrs in total).
bool parseDnsReply(const unsigned char* buf, size_t len, uint16_t id,
                   std::vector<ServerAddr>& out, std::string& why);

// Asks up to 3 DNS servers of the PC's other network adapters (all adapters
// that are up, except loopback and `excludeAdapterGuid`, our VPN adapter).
// 2 s per server, 5 s in total. On success fills `out` and sets `detail` to the
// server that answered; on failure `detail` says why.
bool resolveDirect(const std::string& host, const std::string& excludeAdapterGuid,
                   std::vector<ServerAddr>& out, std::string& detail);

}  // namespace svpn
