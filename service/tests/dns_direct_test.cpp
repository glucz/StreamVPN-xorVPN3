// 04-11: offline tests for dns_direct (reply parser + name validation).
// No network, no elevation. Exit code 0 = all passed.
#include "dns_direct.hpp"

#include <cstdio>
#include <string>
#include <vector>

using svpn::ServerAddr;

namespace {

int g_fail = 0;
int g_run = 0;

void check(bool ok, const char* what) {
  ++g_run;
  if (!ok) {
    ++g_fail;
    std::printf("FAIL: %s\n", what);
  } else {
    std::printf("ok:   %s\n", what);
  }
}

using Bytes = std::vector<unsigned char>;

void put16(Bytes& b, unsigned v) {
  b.push_back(static_cast<unsigned char>(v >> 8));
  b.push_back(static_cast<unsigned char>(v & 0xFF));
}

// Header: id, flags (QR|RD|RA = 0x8180 + extra), counts.
Bytes header(unsigned id, unsigned qd, unsigned an, unsigned flags = 0x8180) {
  Bytes b;
  put16(b, id);
  put16(b, flags);
  put16(b, qd);
  put16(b, an);
  put16(b, 0);
  put16(b, 0);
  return b;
}

void putName(Bytes& b, const std::vector<std::string>& labels) {
  for (const auto& l : labels) {
    b.push_back(static_cast<unsigned char>(l.size()));
    b.insert(b.end(), l.begin(), l.end());
  }
  b.push_back(0);
}

void putQuestion(Bytes& b, unsigned qtype = 1) {
  putName(b, {"vpndkmob", "example", "com"});
  put16(b, qtype);
  put16(b, 1);
}

// Answer whose name is a pointer to the question name (offset 12).
void putAnswer(Bytes& b, unsigned type, unsigned cls, const Bytes& rdata, int rdlenOverride = -1) {
  b.push_back(0xC0);
  b.push_back(12);
  put16(b, type);
  put16(b, cls);
  put16(b, 0);
  put16(b, 60);  // TTL
  put16(b, rdlenOverride >= 0 ? static_cast<unsigned>(rdlenOverride) : static_cast<unsigned>(rdata.size()));
  b.insert(b.end(), rdata.begin(), rdata.end());
}

bool parse(const Bytes& b, unsigned id, std::vector<ServerAddr>& out, std::string& why) {
  return svpn::parseDnsReply(b.data(), b.size(), static_cast<uint16_t>(id), out, why);
}

const Bytes kA = {192, 0, 2, 10};
const Bytes kAAAA = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};

}  // namespace

int main() {
  std::vector<ServerAddr> out;
  std::string why;

  // ---- name validation ----
  check(svpn::validDnsName("vpndkmob.my-expat-network.com"), "valid name");
  check(svpn::validDnsName("vpndkmob.my-expat-network.com."), "valid name with trailing dot");
  check(!svpn::validDnsName(""), "empty name rejected");
  check(!svpn::validDnsName("a..b"), "empty label rejected");
  check(!svpn::validDnsName(std::string(64, 'a') + ".com"), "64-byte label rejected");
  check(svpn::validDnsName(std::string(63, 'a') + ".com"), "63-byte label accepted");
  {
    std::string longName;
    while (longName.size() < 254) longName += "abcdefghi.";
    longName.resize(254);
    if (longName.back() == '.') longName.back() = 'x';
    check(!svpn::validDnsName(longName), "254-byte name rejected");
  }
  check(!svpn::validDnsName("_srv.example.com"), "underscore rejected");
  check(!svpn::validDnsName("-a.example.com"), "leading hyphen rejected");
  check(!svpn::validDnsName("a-.example.com"), "trailing hyphen rejected");
  check(!svpn::validDnsName("a b.com"), "space rejected");
  check(!svpn::validDnsName("1.2.3.4:443"), "colon rejected");

  // ---- query building ----
  {
    unsigned char q[300];
    const size_t n = svpn::buildDnsQuery("vpndkmob.example.com", 0x1234, 1, q, sizeof q);
    check(n == 12 + 22 + 4, "query length");
    check(q[0] == 0x12 && q[1] == 0x34 && q[2] == 0x01 && q[5] == 1, "query header");
    check(svpn::buildDnsQuery("a..b", 1, 1, q, sizeof q) == 0, "query refuses invalid name");
    check(svpn::buildDnsQuery("vpndkmob.example.com", 1, 1, q, 20) == 0, "query refuses small buffer");
  }

  // ---- valid A + AAAA ----
  {
    Bytes b = header(7, 1, 2);
    putQuestion(b);
    putAnswer(b, 1, 1, kA);
    putAnswer(b, 28, 1, kAAAA);
    out.clear();
    check(parse(b, 7, out, why) && out.size() == 2 && out[0].family == AF_INET &&
              out[1].family == AF_INET6,
          "A + AAAA parsed");
  }
  // ---- CNAME then A ----
  {
    Bytes b = header(8, 1, 2);
    putQuestion(b);
    Bytes cname;
    putName(cname, {"real", "example", "com"});
    putAnswer(b, 5, 1, cname);
    putAnswer(b, 1, 1, kA);
    out.clear();
    check(parse(b, 8, out, why) && out.size() == 1, "CNAME chain then A");
  }
  // ---- compression pointer to itself (loop) ----
  {
    Bytes b = header(9, 1, 1);
    putQuestion(b);
    const size_t at = b.size();
    b.push_back(static_cast<unsigned char>(0xC0 | (at >> 8)));
    b.push_back(static_cast<unsigned char>(at & 0xFF));
    put16(b, 1); put16(b, 1); put16(b, 0); put16(b, 60); put16(b, 4);
    b.insert(b.end(), kA.begin(), kA.end());
    out.clear();
    check(!parse(b, 9, out, why) && out.empty(), "self-pointer rejected");
  }
  // ---- truncated header / question / rdata ----
  {
    Bytes b = header(10, 1, 1);
    b.resize(8);
    out.clear();
    check(!parse(b, 10, out, why), "truncated header rejected");
  }
  {
    Bytes b = header(11, 1, 0);
    putQuestion(b);
    b.resize(b.size() - 3);
    out.clear();
    check(!parse(b, 11, out, why), "truncated question rejected");
  }
  {
    Bytes b = header(12, 1, 1);
    putQuestion(b);
    putAnswer(b, 1, 1, kA);
    b.resize(b.size() - 2);
    out.clear();
    check(!parse(b, 12, out, why) && out.empty(), "truncated rdata rejected");
  }
  // ---- RDLENGTH past the end ----
  {
    Bytes b = header(13, 1, 1);
    putQuestion(b);
    putAnswer(b, 1, 1, kA, 200);
    out.clear();
    check(!parse(b, 13, out, why) && out.empty(), "rdlength past end rejected");
  }
  // ---- wrong id, TC, RCODE 3, not a response ----
  {
    Bytes b = header(14, 1, 1);
    putQuestion(b);
    putAnswer(b, 1, 1, kA);
    out.clear();
    check(!parse(b, 15, out, why) && why == "wrong id", "wrong id rejected");
  }
  {
    Bytes b = header(16, 1, 1, 0x8380);  // TC set
    putQuestion(b);
    putAnswer(b, 1, 1, kA);
    out.clear();
    check(!parse(b, 16, out, why) && why == "truncated", "TC rejected");
  }
  {
    Bytes b = header(17, 1, 0, 0x8183);  // NXDOMAIN
    putQuestion(b);
    out.clear();
    check(!parse(b, 17, out, why) && why == "rcode 3", "RCODE 3 rejected");
  }
  {
    Bytes b = header(18, 1, 1, 0x0100);  // a query, not a response
    putQuestion(b);
    putAnswer(b, 1, 1, kA);
    out.clear();
    check(!parse(b, 18, out, why), "non-response rejected");
  }
  // ---- more than 8 answers: capped ----
  {
    Bytes b = header(19, 1, 10);
    putQuestion(b);
    for (int i = 0; i < 10; ++i) {
      Bytes a = {10, 0, 0, static_cast<unsigned char>(i + 1)};
      putAnswer(b, 1, 1, a);
    }
    out.clear();
    check(parse(b, 19, out, why) && out.size() == svpn::kDnsMaxAddrs, "10 answers capped at 8");
  }
  // ---- label > 63 in a reply name ----
  {
    Bytes b = header(20, 1, 0);
    b.push_back(64);  // 0x40: reserved label type
    b.insert(b.end(), 64, 'a');
    b.push_back(0);
    put16(b, 1); put16(b, 1);
    out.clear();
    check(!parse(b, 20, out, why), "label > 63 in reply rejected");
  }
  // ---- A with RDLENGTH 16 ----
  {
    Bytes b = header(21, 1, 1);
    putQuestion(b);
    putAnswer(b, 1, 1, kAAAA);  // 16 bytes under type A
    out.clear();
    check(!parse(b, 21, out, why) && out.empty(), "A with rdlength 16 rejected");
  }
  // ---- class CH ignored ----
  {
    Bytes b = header(22, 1, 2);
    putQuestion(b);
    putAnswer(b, 1, 3, kA);  // CH
    putAnswer(b, 1, 1, kA);
    out.clear();
    check(parse(b, 22, out, why) && out.size() == 1, "class CH ignored");
  }
  // ---- answer count that lies ----
  {
    Bytes b = header(23, 1, 5);
    putQuestion(b);
    putAnswer(b, 1, 1, kA);
    out.clear();
    check(!parse(b, 23, out, why) && out.empty(), "lying answer count rejected");
  }
  // ---- oversized reply ----
  {
    Bytes b = header(24, 1, 0);
    putQuestion(b);
    b.resize(svpn::kDnsMaxReply + 1, 0);
    out.clear();
    check(!parse(b, 24, out, why), "oversized reply rejected");
  }

  std::printf("\n%d/%d passed\n", g_run - g_fail, g_run);
  return g_fail == 0 ? 0 : 1;
}
