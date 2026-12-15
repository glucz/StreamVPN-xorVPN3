//  engine-smoke: proves the OpenVPN engine end to end without a packet tunnel.
//
//    engine-smoke <profile.ovpn>
//
//  Connects with SVPNEngine, takes the tunnel file descriptor it hands over
//  (exactly what the packet tunnel gets), then writes one raw IPv4/UDP DNS
//  query for example.com into it and waits for the answer to come back
//  through the VPN. Exit 0 = connected and real traffic flowed.
//
//  Needs no root and changes nothing on the Mac: the "tunnel" is only the
//  socket pair, so no route or DNS setting is touched.
//
//  Built by macos/build.sh into out/bin/engine-smoke.
//  SPDX-License-Identifier: AGPL-3.0-only

#import <Foundation/Foundation.h>
#import "SVPNEngine.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

@interface Smoke : NSObject <SVPNEngineDelegate>
@property (atomic) int fd;
@property (atomic, copy) NSString *localIPv4;
@property (atomic, copy) NSString *dnsServer;
@property (nonatomic, strong) dispatch_semaphore_t connected;
@property (atomic) BOOL failed;
@end

@implementation Smoke
- (instancetype)init {
  if ((self = [super init])) { _fd = -1; _connected = dispatch_semaphore_create(0); }
  return self;
}
- (BOOL)engineEstablishTunnel:(SVPNTunnelSettings *)s fileDescriptor:(int)fd {
  printf("tunnel settings: remote=%s addresses=%s routes=%s excluded=%s default4=%d default6=%d dns=%s domains=%s mtu=%ld\n",
         s.remoteAddress.UTF8String, s.addresses.description.UTF8String, s.routes.description.UTF8String,
         s.excludedRoutes.description.UTF8String, s.defaultRouteIPv4, s.defaultRouteIPv6,
         s.dnsServers.description.UTF8String, s.searchDomains.description.UTF8String, (long)s.mtu);
  for (SVPNPrefix *p in s.addresses) if (!p.ipv6) { self.localIPv4 = p.address; break; }
  for (NSString *d in s.dnsServers) if (![d containsString:@":"]) { self.dnsServer = d; break; }
  self.fd = fd;
  return YES;
}
- (void)engineEvent:(NSString *)name info:(NSString *)info error:(BOOL)error fatal:(BOOL)fatal {
  printf("EVENT %s%s %s\n", name.UTF8String, fatal ? " (fatal)" : (error ? " (error)" : ""), info.UTF8String);
  if ([name isEqualToString:@"CONNECTED"]) dispatch_semaphore_signal(self.connected);
  if (fatal) { self.failed = YES; dispatch_semaphore_signal(self.connected); }
}
- (void)engineLog:(NSString *)line {
  if (getenv("SMOKE_VERBOSE")) printf("log: %s\n", line.UTF8String);
}
@end

static uint16_t ipChecksum(const uint8_t *p, size_t n) {
  uint32_t sum = 0;
  for (size_t i = 0; i + 1 < n; i += 2) sum += (uint32_t)(p[i] << 8 | p[i + 1]);
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  return (uint16_t)~sum;
}

/// utun header + IPv4 + UDP + a DNS "A example.com" query.
static NSData *dnsQueryPacket(in_addr_t src, in_addr_t dst, uint16_t srcPort, uint16_t queryId) {
  uint8_t dns[64]; size_t d = 0;
  uint8_t hdr[12] = { (uint8_t)(queryId >> 8), (uint8_t)queryId, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 };
  memcpy(dns, hdr, 12); d = 12;
  const char *labels[] = { "example", "com" };
  for (int i = 0; i < 2; i++) { size_t l = strlen(labels[i]); dns[d++] = (uint8_t)l; memcpy(dns + d, labels[i], l); d += l; }
  dns[d++] = 0; dns[d++] = 0; dns[d++] = 1; dns[d++] = 0; dns[d++] = 1; // QTYPE A, QCLASS IN

  size_t udpLen = 8 + d, ipLen = 20 + udpLen;
  NSMutableData *pkt = [NSMutableData dataWithLength:4 + ipLen];
  uint8_t *b = pkt.mutableBytes;
  uint32_t af = htonl(AF_INET); memcpy(b, &af, 4);
  uint8_t *ip = b + 4;
  ip[0] = 0x45; ip[2] = (uint8_t)(ipLen >> 8); ip[3] = (uint8_t)ipLen;
  ip[4] = 0x12; ip[5] = 0x34; ip[8] = 64; ip[9] = IPPROTO_UDP;
  memcpy(ip + 12, &src, 4); memcpy(ip + 16, &dst, 4);
  uint16_t c = ipChecksum(ip, 20); ip[10] = (uint8_t)(c >> 8); ip[11] = (uint8_t)c;
  uint8_t *udp = ip + 20;
  udp[0] = (uint8_t)(srcPort >> 8); udp[1] = (uint8_t)srcPort; udp[2] = 0; udp[3] = 53;
  udp[4] = (uint8_t)(udpLen >> 8); udp[5] = (uint8_t)udpLen; // checksum 0 = none (allowed on IPv4)
  memcpy(udp + 8, dns, d);
  return pkt;
}

int main(int argc, const char *argv[]) {
  @autoreleasepool {
    if (argc != 2) { fprintf(stderr, "usage: engine-smoke <profile.ovpn>\n"); return 2; }
    NSString *profile = [NSString stringWithContentsOfFile:@(argv[1]) encoding:NSUTF8StringEncoding error:nil];
    if (!profile) { fprintf(stderr, "cannot read %s\n", argv[1]); return 2; }
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("core: %s\n", SVPNEngine.coreVersion.UTF8String);

    NSString *evalError = [SVPNEngine evaluateProfile:profile];
    if (evalError) { printf("profile rejected: %s\n", evalError.UTF8String); return 1; }
    printf("profile accepted\n");

    Smoke *smoke = [Smoke new];
    SVPNEngine *engine = [[SVPNEngine alloc] initWithDelegate:smoke];
    __block NSString *runResult = @"(still running)";
    dispatch_semaphore_t finished = dispatch_semaphore_create(0);
    [NSThread detachNewThreadWithBlock:^{
      runResult = [engine runWithProfile:profile connectTimeout:30] ?: @"stopped cleanly";
      dispatch_semaphore_signal(finished);
    }];

    if (dispatch_semaphore_wait(smoke.connected, dispatch_time(DISPATCH_TIME_NOW, 40 * NSEC_PER_SEC)) != 0 || smoke.failed || smoke.fd < 0) {
      printf("FAIL: not connected\n");
      [engine stop];
      dispatch_semaphore_wait(finished, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC));
      return 1;
    }

    NSString *dns = smoke.dnsServer ?: @"8.8.8.8";
    in_addr_t src = inet_addr(smoke.localIPv4.UTF8String), dst = inet_addr(dns.UTF8String);
    uint16_t port = 40000 + (uint16_t)arc4random_uniform(20000), qid = (uint16_t)arc4random();
    BOOL ok = NO;
    for (int attempt = 0; attempt < 3 && !ok; attempt++) {
      NSData *q = dnsQueryPacket(src, dst, port, qid);
      if (write(smoke.fd, q.bytes, q.length) != (ssize_t)q.length) { perror("write"); break; }
      printf("sent DNS query for example.com to %s from %s through the tunnel\n", dns.UTF8String, smoke.localIPv4.UTF8String);
      uint8_t buf[2048];
      NSDate *until = [NSDate dateWithTimeIntervalSinceNow:4];
      while (!ok && until.timeIntervalSinceNow > 0) {
        struct pollfd p = { smoke.fd, POLLIN, 0 };
        if (poll(&p, 1, 250) <= 0) continue;
        ssize_t n = read(smoke.fd, buf, sizeof buf);
        if (n < 4 + 20 + 8 + 12) continue;
        const uint8_t *ip = buf + 4;
        if ((ip[0] >> 4) != 4 || ip[9] != IPPROTO_UDP) continue;
        const uint8_t *udp = ip + (ip[0] & 0x0f) * 4;
        if (((udp[0] << 8) | udp[1]) != 53 || ((udp[2] << 8) | udp[3]) != port) continue;
        const uint8_t *r = udp + 8;
        if (((r[0] << 8) | r[1]) != qid) continue;
        int answers = (r[6] << 8) | r[7], rcode = r[3] & 0x0f;
        printf("DNS answer came back through the tunnel: rcode=%d answers=%d\n", rcode, answers);
        ok = (rcode == 0 && answers > 0);
      }
    }
    printf("bytes over the VPN: in=%lld out=%lld\n", engine.bytesIn, engine.bytesOut);
    [engine stop];
    dispatch_semaphore_wait(finished, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC));
    close(smoke.fd);
    printf("engine ended: %s\n%s\n", runResult.UTF8String, ok ? "PASS" : "FAIL: no DNS answer through the tunnel");
    return ok ? 0 : 1;
  }
}
