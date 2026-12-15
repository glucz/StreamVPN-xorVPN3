//  SVPNEngine: OpenVPN 3 Core behind an Objective-C interface (see SVPNEngine.h).
//
//  Built by macos/build.sh into libStreamVPNEngine.a, together with
//  OpenVPN 3's client API, using the same defines as that translation unit
//  (USE_TUN_BUILDER, USE_OPENSSL, …). Modelled on the Windows tunnel service's
//  engine_bridge.cpp.
//
//  SPDX-License-Identifier: AGPL-3.0-only

#define OPENVPN_CORE_API_VISIBILITY_HIDDEN
#include <client/ovpncli.cpp> // must be the first OpenVPN include

#import "SVPNEngine.h"

#include <sys/socket.h>
#include <unistd.h>
#include <fcntl.h>

#include <atomic>
#include <memory>
#include <mutex>

using namespace openvpn;

@implementation SVPNPrefix
- (instancetype)initWithAddress:(NSString *)address prefixLength:(NSInteger)prefixLength ipv6:(BOOL)ipv6 {
  if ((self = [super init])) {
    _address = [address copy];
    _prefixLength = prefixLength;
    _ipv6 = ipv6;
  }
  return self;
}
- (NSString *)description {
  return [NSString stringWithFormat:@"%@/%ld", _address, (long)_prefixLength];
}
@end

@implementation SVPNTunnelSettings
- (instancetype)init {
  if ((self = [super init])) {
    _addresses = @[];
    _routes = @[];
    _excludedRoutes = @[];
    _dnsServers = @[];
    _searchDomains = @[];
  }
  return self;
}
@end

static NSString *NS(const std::string &s) {
  return [[NSString alloc] initWithBytes:s.data() length:s.size() encoding:NSUTF8StringEncoding] ?: @"";
}

static SVPNPrefix *prefix(const std::string &address, int length, bool ipv6) {
  return [[SVPNPrefix alloc] initWithAddress:NS(address) prefixLength:length ipv6:ipv6];
}

namespace {

/// The OpenVPN 3 client. Collects the TunBuilder callbacks into an
/// SVPNTunnelSettings and forwards events and log lines to the delegate.
class EngineClient : public ClientAPI::OpenVPNClient {
public:
  explicit EngineClient(id<SVPNEngineDelegate> delegate) : delegate_(delegate) {}

  // --- events and logging ---------------------------------------------------
  void event(const ClientAPI::Event &e) override {
    [delegate_ engineEvent:NS(e.name) info:NS(e.info) error:e.error fatal:e.fatal];
  }
  void log(const ClientAPI::LogInfo &l) override {
    std::string t = l.text;
    while (!t.empty() && (t.back() == '\n' || t.back() == '\r')) t.pop_back();
    [delegate_ engineLog:NS(t)];
  }
  void acc_event(const ClientAPI::AppCustomControlMessageEvent &) override {}
  void external_pki_cert_request(ClientAPI::ExternalPKICertRequest &r) override {
    r.error = true;
    r.errorText = "external PKI not supported";
  }
  void external_pki_sign_request(ClientAPI::ExternalPKISignRequest &r) override {
    r.error = true;
    r.errorText = "external PKI not supported";
  }
  bool pause_on_connection_timeout() override { return false; }

  // --- TunBuilder -------------------------------------------------------------
  bool tun_builder_new() override {
    settings_ = [SVPNTunnelSettings new];
    return true;
  }
  bool tun_builder_set_layer(int layer) override { return layer == 3; } // tun only
  bool tun_builder_set_remote_address(const std::string &address, bool) override {
    settings_.remoteAddress = NS(address);
    return true;
  }
  bool tun_builder_add_address(const std::string &address, int prefix_length,
                               const std::string &, bool ipv6, bool) override {
    settings_.addresses = [settings_.addresses arrayByAddingObject:prefix(address, prefix_length, ipv6)];
    return true;
  }
  bool tun_builder_reroute_gw(bool ipv4, bool ipv6, unsigned int flags) override {
    // EMULATED_EXCLUDE_ROUTES and similar flags need no action: Network
    // Extension keeps the tunnel's own sockets out of the tunnel.
    if (ipv4) settings_.defaultRouteIPv4 = YES;
    if (ipv6) settings_.defaultRouteIPv6 = YES;
    return true;
  }
  bool tun_builder_add_route(const std::string &address, int prefix_length, int, bool ipv6) override {
    settings_.routes = [settings_.routes arrayByAddingObject:prefix(address, prefix_length, ipv6)];
    return true;
  }
  bool tun_builder_exclude_route(const std::string &address, int prefix_length, int, bool ipv6) override {
    settings_.excludedRoutes = [settings_.excludedRoutes arrayByAddingObject:prefix(address, prefix_length, ipv6)];
    return true;
  }
  bool tun_builder_set_dns_options(const DnsOptions &dns) override {
    for (const auto &[priority, server] : dns.servers) {
      for (const auto &a : server.addresses)
        settings_.dnsServers = [settings_.dnsServers arrayByAddingObject:NS(a.address)];
      for (const auto &d : server.domains)
        settings_.searchDomains = [settings_.searchDomains arrayByAddingObject:NS(d.domain)];
    }
    for (const auto &d : dns.search_domains)
      settings_.searchDomains = [settings_.searchDomains arrayByAddingObject:NS(d.domain)];
    return true;
  }
  bool tun_builder_set_mtu(int mtu) override {
    settings_.mtu = mtu;
    return true;
  }
  bool tun_builder_set_session_name(const std::string &) override { return true; }
  bool tun_builder_add_proxy_bypass(const std::string &) override { return true; }
  bool tun_builder_set_proxy_auto_config_url(const std::string &) override { return true; }
  bool tun_builder_set_proxy_http(const std::string &, int) override { return true; }
  bool tun_builder_set_proxy_https(const std::string &, int) override { return true; }
  bool tun_builder_add_wins_server(const std::string &) override { return true; }
  bool tun_builder_set_allow_family(int, bool) override { return true; }
  bool tun_builder_set_allow_local_dns(bool) override { return true; }

  int tun_builder_establish() override {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) != 0) {
      log(ClientAPI::LogInfo(std::string("SVPNEngine: socketpair failed: ") + strerror(errno)));
      return -1;
    }
    // Room for bursts in both directions (a full-size packet plus header).
    int size = 4 * 1024 * 1024;
    for (int fd : pair) {
      setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof size);
      setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof size);
      fcntl(fd, F_SETFD, FD_CLOEXEC);
    }
    // pair[0] is the engine's end (OpenVPN 3 owns and closes it);
    // pair[1] goes to the delegate, which owns it from here on if it
    // returns YES; on NO both ends are closed here.
    if (![delegate_ engineEstablishTunnel:settings_ fileDescriptor:pair[1]]) {
      close(pair[0]);
      close(pair[1]);
      return -1;
    }
    return pair[0];
  }

  bool tun_builder_persist() override { return false; }
  void tun_builder_teardown(bool) override {}

private:
  __weak id<SVPNEngineDelegate> delegate_;
  SVPNTunnelSettings *settings_ = [SVPNTunnelSettings new];
};

} // namespace

@implementation SVPNEngine {
  __weak id<SVPNEngineDelegate> _delegate;
  std::mutex _lock;
  std::unique_ptr<EngineClient> _client;
  std::atomic<bool> _stopRequested;
}

- (instancetype)initWithDelegate:(id<SVPNEngineDelegate>)delegate {
  if ((self = [super init])) {
    _delegate = delegate;
    _stopRequested = false;
  }
  return self;
}

+ (void)initialize {
  if (self == [SVPNEngine class]) {
    static ClientAPI::OpenVPNClientHelper *helper = new ClientAPI::OpenVPNClientHelper(); // process-wide init
    (void)helper;
  }
}

static ClientAPI::Config makeConfig(NSString *profile, NSInteger connectTimeout) {
  ClientAPI::Config cfg;
  cfg.content = profile.UTF8String ?: "";
  cfg.connTimeout = (int)connectTimeout;
  cfg.guiVersion = "StreamVPN macOS";
  cfg.dco = false;        // no kernel offload on macOS; scramble needs userspace anyway
  cfg.tunPersist = false;
  return cfg;
}

+ (nullable NSString *)evaluateProfile:(NSString *)profile {
  ClientAPI::OpenVPNClientHelper helper;
  const ClientAPI::EvalConfig eval = helper.eval_config(makeConfig(profile, 0));
  return eval.error ? NS(eval.message) : nil;
}

- (nullable NSString *)runWithProfile:(NSString *)profile connectTimeout:(NSInteger)connectTimeout {
  id<SVPNEngineDelegate> delegate = _delegate;
  if (!delegate) return @"no delegate";
  {
    std::lock_guard<std::mutex> lk(_lock);
    if (_stopRequested) return nil;
    _client = std::make_unique<EngineClient>(delegate);
  }
  const ClientAPI::Config cfg = makeConfig(profile, connectTimeout);
  const ClientAPI::EvalConfig eval = _client->eval_config(cfg);
  NSString *result = nil;
  if (eval.error) {
    result = [@"invalid profile: " stringByAppendingString:NS(eval.message)];
  } else {
    const ClientAPI::Status st = _client->connect(); // blocks until the session ends
    if (st.error)
      result = st.message.empty() ? NS(st.status) : NS(st.message);
  }
  std::lock_guard<std::mutex> lk(_lock);
  _client.reset();
  return (result != nil && !_stopRequested) ? result : nil;
}

- (void)stop {
  std::lock_guard<std::mutex> lk(_lock);
  _stopRequested = true;
  if (_client) _client->stop();
}

- (int64_t)bytesIn {
  std::lock_guard<std::mutex> lk(_lock);
  return _client ? _client->transport_stats().bytesIn : 0;
}

- (int64_t)bytesOut {
  std::lock_guard<std::mutex> lk(_lock);
  return _client ? _client->transport_stats().bytesOut : 0;
}

+ (NSString *)coreVersion {
  return NS(ClientAPI::OpenVPNClientHelper::platform());
}

@end
