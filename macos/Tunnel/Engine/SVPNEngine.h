//  SVPNEngine: a small Objective-C face for OpenVPN 3 Core (with StreamVPN's
//  XOR scramble patch), so the Swift packet tunnel can drive it.
//
//  The engine runs synchronously on a thread the caller owns
//  (-runWithProfile: blocks until the session ends). When the server has
//  pushed its settings, the engine asks the delegate to set up the tunnel and
//  hands it a file descriptor: one end of a datagram socket pair. Each
//  datagram on it is one IP packet with a 4-byte utun header (the address
//  family, big-endian), in both directions.
//
//  SPDX-License-Identifier: AGPL-3.0-only

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// One address or route: "10.8.0.2" / 24.
@interface SVPNPrefix : NSObject
@property (nonatomic, readonly) NSString *address;
@property (nonatomic, readonly) NSInteger prefixLength;
@property (nonatomic, readonly) BOOL ipv6;
- (instancetype)initWithAddress:(NSString *)address prefixLength:(NSInteger)prefixLength ipv6:(BOOL)ipv6;
@end

/// What the server pushed, gathered from OpenVPN 3's TunBuilder callbacks.
@interface SVPNTunnelSettings : NSObject
@property (nonatomic, copy, nullable) NSString *remoteAddress;   // the VPN server's IP
@property (nonatomic, copy) NSArray<SVPNPrefix *> *addresses;
@property (nonatomic, copy) NSArray<SVPNPrefix *> *routes;
@property (nonatomic, copy) NSArray<SVPNPrefix *> *excludedRoutes;
@property (nonatomic) BOOL defaultRouteIPv4;                     // redirect-gateway for IPv4
@property (nonatomic) BOOL defaultRouteIPv6;
@property (nonatomic, copy) NSArray<NSString *> *dnsServers;
@property (nonatomic, copy) NSArray<NSString *> *searchDomains;
@property (nonatomic) NSInteger mtu;                             // 0 = not pushed
@end

@protocol SVPNEngineDelegate <NSObject>
/// Called on the engine thread once the settings are known. Apply them (for
/// a packet tunnel: setTunnelNetworkSettings), start moving packets on
/// `fd`, and return YES; or return NO to abort the session. The engine
/// thread waits for this method, so it may block until the settings apply.
/// The engine closes its own end of the socket pair; the delegate owns `fd`
/// and must close it when the session ends.
- (BOOL)engineEstablishTunnel:(SVPNTunnelSettings *)settings fileDescriptor:(int)fd;

/// Engine events: name is OpenVPN 3's event name ("CONNECTED", "RECONNECTING",
/// "AUTH_FAILED", "TRANSPORT_ERROR", …). Called on the engine thread.
- (void)engineEvent:(NSString *)name info:(NSString *)info error:(BOOL)error fatal:(BOOL)fatal;

/// One log line from the engine. Called on the engine thread.
- (void)engineLog:(NSString *)line;
@end

@interface SVPNEngine : NSObject

- (instancetype)initWithDelegate:(id<SVPNEngineDelegate>)delegate NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;

/// Checks a profile without connecting. Returns nil when OpenVPN 3 accepts
/// it, otherwise its error message.
+ (nullable NSString *)evaluateProfile:(NSString *)profile;

/// Connects and blocks until the session ends. Returns nil after a clean
/// -stop, otherwise the reason it ended. `connectTimeout` bounds each
/// connection attempt in seconds (0 = the engine's default).
- (nullable NSString *)runWithProfile:(NSString *)profile connectTimeout:(NSInteger)connectTimeout;

/// Ends the session; safe from any thread, and before or during run.
- (void)stop;

/// Bytes moved over the VPN transport so far.
@property (nonatomic, readonly) int64_t bytesIn;
@property (nonatomic, readonly) int64_t bytesOut;

/// OpenVPN 3's version string, for the log and the About box.
+ (NSString *)coreVersion;

@end

NS_ASSUME_NONNULL_END
