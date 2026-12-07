// StreamVPN tunnel-service IPC protocol (named pipe, JSON-lines).
// Full schema + threat model: docs/TUNNEL-SERVICE.md
#pragma once

#include <string>

namespace svpn {

// Bump when the wire format changes incompatibly. The service rejects any
// message whose "v" does not match (AC-9: app/service drift safety).
constexpr int kProtocolVersion = 1;

constexpr wchar_t kPipeName[] = L"\\\\.\\pipe\\StreamVPNTunnel";

// Service-side session states (AC-8).
enum class State { Disconnected, Connecting, Connected, Error };

inline const char* to_string(State s) {
  switch (s) {
    case State::Disconnected: return "disconnected";
    case State::Connecting:   return "connecting";
    case State::Connected:    return "connected";
    case State::Error:        return "error";
  }
  return "disconnected";
}

} // namespace svpn
