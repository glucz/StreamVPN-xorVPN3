//  The OpenVPN packet tunnel (direct-download build of StreamVPN for Mac).
//
//  Runs OpenVPN 3 (with StreamVPN's XOR scramble patch) in this process
//  through SVPNEngine. The app starts it with the chosen .ovpn profile in the
//  start options; the profile is never saved in the VPN configuration, because
//  that is stored readable by every user and the profile holds the account's
//  private key.
//
//  How a start ends, for the app's fallback logic (Core/Fallback.swift):
//    connected              -> startTunnel's completion gets nil
//    wrong account/cert     -> TunnelError.authFailed
//    server name not found  -> TunnelError.lookupFailed
//    server cert unverified -> TunnelError.certFailed (clock, captive portal)
//    anything else          -> TunnelError.engineFailed(message)
//  The app can also ask for the live state with a provider message ("status").
//
//  SPDX-License-Identifier: AGPL-3.0-only

import Foundation
import NetworkExtension
import os

enum TunnelError: Int, Error, CustomNSError {
  case noProfile = 1, authFailed = 2, lookupFailed = 3, engineFailed = 4, settingsFailed = 5, certFailed = 6
  static let domain = "com.streamvpn.tunnel"
  static var errorDomain: String { domain }

  /// What macOS and the app show, instead of "com.streamvpn.tunnel error 4".
  var errorUserInfo: [String: Any] {
    let text: String
    switch self {
    case .noProfile: text = "The VPN didn’t get its settings. Please try again."
    case .authFailed: text = "The server didn’t accept this account."
    case .lookupFailed: text = "The VPN server couldn’t be found. Check your internet connection."
    case .engineFailed: text = "The OpenVPN connection couldn’t be made."
    case .settingsFailed: text = "macOS didn’t accept the VPN’s network settings."
    case .certFailed: text = "The server’s identity couldn’t be checked."
    }
    return [NSLocalizedDescriptionKey: text]
  }
}

final class PacketTunnelProvider: NEPacketTunnelProvider, SVPNEngineDelegate {
  private let logger = Logger(subsystem: "com.streamvpn.tunnel", category: "engine")
  private let state = NSLock()

  // Guarded by `state`.
  private var engine: SVPNEngine?
  private var pump: PacketPump?
  private var startCompletion: ((Error?) -> Void)?
  private var stopCompletion: (() -> Void)?
  private var problem: TunnelError?
  private var lastEvent = "starting"
  private var recentLog: [String] = []
  private var connected = false

  // MARK: - Start and stop

  override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
    guard let profile = options?["profile"] as? String, !profile.isEmpty else {
      logger.error("start without a profile")
      completionHandler(TunnelError.noProfile)
      return
    }
    let timeout = (options?["connectTimeout"] as? NSNumber)?.intValue ?? 30
    let engine = SVPNEngine(delegate: self)
    locked {
      self.engine = engine
      self.startCompletion = completionHandler
      self.problem = nil
      self.connected = false
    }
    logger.info("starting OpenVPN (\(SVPNEngine.coreVersion(), privacy: .public))")
    let thread = Thread { [weak self] in
      let result = engine.run(withProfile: profile, connectTimeout: timeout)
      self?.engineFinished(result)
    }
    thread.name = "openvpn3"
    thread.stackSize = 2 << 20
    thread.start()
  }

  override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
    logger.info("stop, reason \(reason.rawValue)")
    let engine: SVPNEngine? = locked {
      stopCompletion = completionHandler
      return self.engine
    }
    guard let engine else { return finishStop() }
    engine.stop()   // engineFinished() completes the stop once the engine thread ends
  }

  private func engineFinished(_ result: String?) {
    logger.info("engine ended: \(result ?? "stopped", privacy: .public)")
    let (start, stop, pump, problem) = locked { () -> (((Error?) -> Void)?, (() -> Void)?, PacketPump?, TunnelError?) in
      defer {
        self.startCompletion = nil
        self.pump = nil
        self.engine = nil
        self.connected = false
      }
      return (self.startCompletion, self.stopCompletion, self.pump, self.problem)
    }
    pump?.stop()
    let error = result == nil ? nil : (problem ?? .engineFailed)
    if let start {
      start(error ?? TunnelError.engineFailed)          // never reached CONNECTED
    } else if stop == nil {
      cancelTunnelWithError(error)                       // dropped after connecting
    }
    if stop != nil { finishStop() }
  }

  private func finishStop() {
    let done: (() -> Void)? = locked {
      defer { stopCompletion = nil }
      return stopCompletion
    }
    done?()
  }

  // MARK: - SVPNEngineDelegate

  func engineEstablishTunnel(_ s: SVPNTunnelSettings, fileDescriptor fd: Int32) -> Bool {
    let settings = Self.networkSettings(from: s)
    let applied = DispatchSemaphore(value: 0)
    var failure: Error?
    setTunnelNetworkSettings(settings) { error in
      failure = error
      applied.signal()
    }
    guard applied.wait(timeout: .now() + 15) == .success, failure == nil else {
      logger.error("tunnel settings failed: \(String(describing: failure), privacy: .public)")
      locked { problem = .settingsFailed }
      return false   // the engine closes `fd`
    }
    // After a reconnect the engine makes a new socket pair: retire the old
    // pump (it closes its socket) so only one reads the packet flow.
    let pump = PacketPump(fd: fd, flow: packetFlow, dropIPv6: Self.blocksIPv6(s))
    let old: PacketPump? = locked {
      defer { self.pump = pump }
      return self.pump
    }
    old?.stop()
    pump.start()
    return true
  }

  func engineEvent(_ name: String, info: String, error: Bool, fatal: Bool) {
    // `info` can hold server and tunnel addresses: private in the log.
    logger.info("event \(name, privacy: .public) \(info, privacy: .private)")
    let start: ((Error?) -> Void)? = locked {
      lastEvent = name
      switch name {
      case "AUTH_FAILED", "CERT_VERIFY_FAIL", "TLS_VERSION_MIN", "CLIENT_RESTART":
        // CERT_VERIFY_FAIL is the server's certificate not checking out on
        // this Mac (wrong clock, a hotel login page), not a bad account.
        if name == "AUTH_FAILED" { problem = .authFailed }
        if name == "CERT_VERIFY_FAIL" { problem = .certFailed }
      case "TRANSPORT_ERROR", "RESOLVE_ERROR":
        if info.localizedCaseInsensitiveContains("resolve") { problem = .lookupFailed }
      default: break
      }
      guard name == "CONNECTED" else { return nil }
      connected = true
      problem = nil
      defer { startCompletion = nil }
      return startCompletion
    }
    if name == "CONNECTED" {
      reasserting = false
      start?(nil)
    } else if name == "RECONNECTING", locked({ connected }) {
      reasserting = true
    }
  }

  func engineLog(_ line: String) {
    logger.debug("\(line, privacy: .private)")
    // OpenVPN 3 reports a failed server lookup only in its log
    // ("Transport Error: DNS resolve error on '…'"), then retries.
    let lookupFailed = line.contains("DNS resolve error")
    locked {
      if lookupFailed && !connected { problem = .lookupFailed }
      recentLog.append(line)
      if recentLog.count > 300 { recentLog.removeFirst(recentLog.count - 300) }
    }
  }

  // MARK: - App messages

  /// "status" → JSON {event, problem, bytesIn, bytesOut}; "log" → recent engine lines.
  override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
    let request = String(decoding: messageData, as: UTF8.self)
    let reply: [String: Any] = locked {
      if request == "log" { return ["log": recentLog] }
      return [
        "event": lastEvent,
        "problem": problem?.rawValue ?? 0,
        "bytesIn": engine?.bytesIn ?? 0,
        "bytesOut": engine?.bytesOut ?? 0,
      ]
    }
    completionHandler?(try? JSONSerialization.data(withJSONObject: reply))
  }

  // MARK: - Settings

  static func networkSettings(from s: SVPNTunnelSettings) -> NEPacketTunnelNetworkSettings {
    let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: s.remoteAddress ?? "127.0.0.1")

    let v4 = s.addresses.filter { !$0.ipv6 }
    if !v4.isEmpty {
      let ipv4 = NEIPv4Settings(addresses: v4.map(\.address), subnetMasks: v4.map { mask(prefix: $0.prefixLength) })
      var included = s.routes.filter { !$0.ipv6 }.map { NEIPv4Route(destinationAddress: $0.address, subnetMask: mask(prefix: $0.prefixLength)) }
      if s.defaultRouteIPv4 { included.append(.default()) }
      ipv4.includedRoutes = included
      ipv4.excludedRoutes = s.excludedRoutes.filter { !$0.ipv6 }.map { NEIPv4Route(destinationAddress: $0.address, subnetMask: mask(prefix: $0.prefixLength)) }
      settings.ipv4Settings = ipv4
    }

    let v6 = s.addresses.filter(\.ipv6)
    if v6.isEmpty && s.defaultRouteIPv4 {
      // The server is IPv4-only. Take all IPv6 into the tunnel anyway, with a
      // private placeholder address, so PacketPump can drop it: otherwise it
      // would bypass the VPN on an IPv6 network.
      let ipv6 = NEIPv6Settings(addresses: [Self.ipv6Placeholder], networkPrefixLengths: [64])
      ipv6.includedRoutes = [.default()]
      settings.ipv6Settings = ipv6
    } else if !v6.isEmpty {
      let ipv6 = NEIPv6Settings(addresses: v6.map(\.address), networkPrefixLengths: v6.map { NSNumber(value: $0.prefixLength) })
      var included = s.routes.filter(\.ipv6).map { NEIPv6Route(destinationAddress: $0.address, networkPrefixLength: NSNumber(value: $0.prefixLength)) }
      if s.defaultRouteIPv6 { included.append(.default()) }
      ipv6.includedRoutes = included
      ipv6.excludedRoutes = s.excludedRoutes.filter(\.ipv6).map { NEIPv6Route(destinationAddress: $0.address, networkPrefixLength: NSNumber(value: $0.prefixLength)) }
      settings.ipv6Settings = ipv6
    }

    // With the default route through the tunnel, every DNS query goes to the
    // VPN's servers (StreamVPN pushes public resolvers and filters AAAA
    // answers), never the local network's: a local resolver would answer
    // for the Mac's real location. If a server pushes none, public ones are
    // used rather than the local network's.
    let fullTunnel = s.defaultRouteIPv4 || s.defaultRouteIPv6
    let servers = s.dnsServers.isEmpty && fullTunnel ? Self.fallbackDNS : s.dnsServers
    if !servers.isEmpty {
      let dns = NEDNSSettings(servers: servers)
      if !s.searchDomains.isEmpty { dns.searchDomains = s.searchDomains }
      if fullTunnel { dns.matchDomains = [""] }
      settings.dnsSettings = dns
    }
    if s.mtu > 0 { settings.mtu = NSNumber(value: s.mtu) }
    return settings
  }

  /// Used only when a full-tunnel server pushes no DNS servers.
  static let fallbackDNS = ["8.8.8.8", "8.8.4.4"]

  /// A unique-local address used only to block IPv6 (see above).
  static let ipv6Placeholder = "fd5e:7a3b:56f1::2"

  /// True when IPv6 is routed into the tunnel only to be dropped.
  static func blocksIPv6(_ s: SVPNTunnelSettings) -> Bool {
    s.defaultRouteIPv4 && !s.addresses.contains(where: \.ipv6)
  }

  static func mask(prefix: Int) -> String {
    let p = max(0, min(32, prefix))
    let bits: UInt32 = p == 0 ? 0 : ~UInt32(0) << (32 - p)
    return "\(bits >> 24 & 255).\(bits >> 16 & 255).\(bits >> 8 & 255).\(bits & 255)"
  }

  // MARK: -

  private func locked<T>(_ body: () -> T) -> T {
    state.lock(); defer { state.unlock() }
    return body()
  }
}
