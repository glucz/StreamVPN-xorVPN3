//  Moves IP packets between macOS's packet flow and the OpenVPN engine.
//
//  The engine's side is a datagram socket: one IP packet per datagram, with a
//  4-byte utun header (address family, big-endian) in front. NEPacketTunnelFlow
//  carries the family separately, so the pump adds or strips that header.
//
//  SPDX-License-Identifier: AGPL-3.0-only

import Foundation
import NetworkExtension

final class PacketPump {
  private let fd: Int32
  private weak var flow: NEPacketTunnelFlow?
  private let queue = DispatchQueue(label: "com.streamvpn.tunnel.pump")
  private var source: DispatchSourceRead?
  private var stopped = false
  private let lock = NSLock()
  private let dropIPv6: Bool

  /// Takes ownership of `fd`: it is closed by `stop()`. With `dropIPv6`, IPv6
  /// packets from macOS are discarded (the server is IPv4-only; see
  /// PacketTunnelProvider.networkSettings).
  init(fd: Int32, flow: NEPacketTunnelFlow, dropIPv6: Bool = false) {
    self.fd = fd
    self.flow = flow
    self.dropIPv6 = dropIPv6
    let flags = fcntl(fd, F_GETFL)
    _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
  }

  func start() {
    let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
    src.setEventHandler { [weak self] in self?.drainEngine() }
    src.setCancelHandler { [fd] in close(fd) }
    source = src
    src.resume()
    readFromSystem()
  }

  func stop() {
    lock.lock(); defer { lock.unlock() }
    guard !stopped else { return }
    stopped = true
    source?.cancel()
  }

  private var isStopped: Bool {
    lock.lock(); defer { lock.unlock() }
    return stopped
  }

  /// Engine → macOS: read every waiting datagram, strip the header, hand the
  /// batch to the packet flow.
  private func drainEngine() {
    var packets: [Data] = []
    var families: [NSNumber] = []
    var buffer = [UInt8](repeating: 0, count: 65_536)
    while true {
      let n = buffer.withUnsafeMutableBytes { recv(fd, $0.baseAddress, $0.count, 0) }
      if n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) { break }   // drained
      if n <= 0 {
        // The engine closed its end (reconnect or stop): retire this pump
        // instead of waking up on a dead socket.
        flush(&packets, &families)
        stop()
        return
      }
      guard n > 4 else { continue }
      let family = Int32(buffer[0]) << 24 | Int32(buffer[1]) << 16 | Int32(buffer[2]) << 8 | Int32(buffer[3])
      packets.append(Data(buffer[4..<n]))
      families.append(NSNumber(value: family))
      if packets.count >= 64 { flush(&packets, &families) }
    }
    flush(&packets, &families)
  }

  private func flush(_ packets: inout [Data], _ families: inout [NSNumber]) {
    guard !packets.isEmpty else { return }
    flow?.writePackets(packets, withProtocols: families)
    packets.removeAll(keepingCapacity: true)
    families.removeAll(keepingCapacity: true)
  }

  /// macOS → engine: keep reading from the packet flow and send each packet
  /// to the engine with its header.
  private func readFromSystem() {
    flow?.readPackets { [weak self] packets, families in
      guard let self, !self.isStopped else { return }
      for (packet, family) in zip(packets, families) {
        if self.dropIPv6 && family.int32Value == AF_INET6 { continue }
        var header = family.uint32Value.bigEndian
        var frame = Data(bytes: &header, count: 4)
        frame.append(packet)
        // Under the lock, so stop() can't close the socket mid-send (or its
        // number be reused by then).
        self.lock.lock()
        if !self.stopped {
          _ = frame.withUnsafeBytes { send(self.fd, $0.baseAddress, $0.count, 0) }
        }
        self.lock.unlock()
        // A full socket buffer drops the packet, as a congested link would;
        // TCP inside the tunnel recovers.
      }
      self.readFromSystem()
    }
  }
}
