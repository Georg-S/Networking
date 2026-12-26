# Networking

A C++17 TCP and WebSocket (`ws://` / `wss://`) networking library built on Boost.Asio and Boost.Beast with optional **Post-Quantum TLS 1.3** support (OpenSSL 3.5+).

## Requirements
- C++17 compiler (MSVC, GCC, Clang)
- Boost headers — Boost.Asio and Boost.Beast (`BOOST_ROOT` or system Boost)
- OpenSSL 3.5+ (`OPENSSL_ROOT_DIR` or system OpenSSL; linked statically by default on Windows, dynamically on Linux/macOS)
- CMake 3.21+

## Usage

### Server (TCP / TLS)
```cpp
#include "TCPServer.hpp"

// Plain TCP
net::TCPServer plainServer("127.0.0.1", 50000, /*authMaxBodySize=*/4096);
plainServer.start();

// TLS 1.3
net::TLSServerConfig tlsCfg{ "config/server.crt", "config/server.key" };
net::TCPServer tlsServer("0.0.0.0", 50000, 4096, tlsCfg);
tlsServer.setMaxAllowedConnections(64);
tlsServer.setAuthenticationTimeout(std::chrono::seconds(10));
tlsServer.setMaxMessageBodySize(64 * 1024);                        // default max body size
tlsServer.setMaxMessageBodySize(MyMsg::MapData, 16 * 1024 * 1024); // per-type override
tlsServer.start();
```

### Server (WebSocket & multi-listener)
A single `TCPServer` can run multiple listeners (TCP, TLS, `ws://`, and `wss://`) simultaneously — all connected clients share the same session map, IDs, authentication, size limits, and broadcasts.

```cpp
#include "TCPServer.hpp"

net::TLSServerConfig tlsCfg{ "config/server.crt", "config/server.key" };

net::TCPServer server(/*authMaxBodySize=*/4096);
server.addTCPListener("0.0.0.0", 50000, tlsCfg);                                           // desktop TCP/TLS
server.addWebSocketListener("127.0.0.1", 50001, std::nullopt, net::WebSocketServerConfig{ "/ws" }); // ws:// behind reverse proxy
server.addWebSocketListener("0.0.0.0", 50002, tlsCfg, net::WebSocketServerConfig{ "/ws" });         // direct wss://
server.start();
```

`WebSocketServerConfig::targetPath` validates the HTTP Upgrade request path (query strings like `/ws?room=42` are allowed; mismatched paths receive HTTP `404`). Set `targetPath` to `""` to accept any path.

### Client
```cpp
#include "TCPClient.hpp"

// Plain TCP
net::TCPClient plainClient("127.0.0.1", 50000);
plainClient.connectToServer();

// TLS 1.3 (verifies server certificate chain + serverAuth against your private CA)
net::TLSClientConfig tlsCfg{ "config/ca.crt" };
net::TCPClient tlsClient("127.0.0.1", 50000, tlsCfg);
tlsClient.connectToServer();

// WebSocket (ws:// or wss://)
net::TCPClient wsClient("127.0.0.1", 50001, std::nullopt, net::WebSocketClientConfig{ "/ws" });
wsClient.connectToServer();

net::TCPClient wssClient("127.0.0.1", 50002, tlsCfg, net::WebSocketClientConfig{ "/ws" });
wssClient.connectToServer();
```

### WebSocket binary framing (for browser clients)
WebSocket sessions send and expect **binary frames** (`ws.binaryType = "arraybuffer"` in JavaScript), with one serialized `net::Message` per frame matching the TCP wire layout:

| Offset | Size | Field |
|---|---|---|
| `0` | 4 bytes (`uint32`) | `toID` (`0` = `SERVER`, `1` = `BROADCAST`, `>= 2` = client session ID) |
| `4` | 4 bytes (`uint32`) | `messageType` |
| `8` | 4 bytes (`uint32`) | `bodySize` |
| `12` | `bodySize` bytes | Body payload |

Text frames or binary frames whose byte length does not equal `12 + bodySize` are rejected and the session is closed.

### Security notes
- TLS mode enforces **TLS 1.3 minimum** with compression and renegotiation disabled; plain-TCP / `ws://` clients connecting to a TLS listener are rejected during the handshake (5 s timeout covering TLS + WebSocket upgrade).
- **Post-Quantum Cryptography (default, `requirePostQuantum = true`):**
  - **Key exchange:** enforced hybrid PQ groups (`X25519MLKEM768:SecP384r1MLKEM1024`, combining classical ECC with NIST FIPS 203 ML-KEM).
  - **Certificates & signatures:** enforced NIST FIPS 204 ML-DSA (`mldsa65:mldsa87`); classical RSA/ECDSA certificates are rejected.
  - **Traffic encryption:** TLS 1.3 `AES-256-GCM` / `ChaCha20-Poly1305`.
- **Browser WebSocket deployments:**
  - Behind a reverse proxy (e.g. nginx terminating public HTTPS/WSS): bind a `ws://` listener to `127.0.0.1` so the proxy handles public certificates and scaling.
  - Direct browser `wss://` with classical CA certificates (e.g. Let's Encrypt ECDSA/RSA): set `tlsCfg.requirePostQuantum = false`. TLS 1.3 remains enforced and `X25519MLKEM768` is still preferred while allowing classical fallback and ECDSA/RSA certificates.
- The C++ client verifies the server certificate chain and `extendedKeyUsage=serverAuth` against `ca.crt` without hostname verification. This is safe **because the CA is private** — only certificates signed by your `ca.key` are trusted. Keep `ca.key` strictly for signing server certificates.

## Certificates

| File | Visibility | Where it goes |
|---|---|---|
| `ca.crt` | Public | Ship with clients (e.g. `<exeDir>/config/ca.crt`); safe to commit |
| `server.crt` | Public | Place on server (e.g. `<exeDir>/config/server.crt`); safe to commit |
| `server.key` | **Secret** | Place manually on the server machine (`<exeDir>/config/server.key`). **Never commit or ship with clients.** |
| `ca.key` | **Secret** | Keep offline/private; only needed to issue or renew `server.crt`. **Never commit.** |

### Generate certificates

**Windows (PowerShell):**
```powershell
.\tools\generate_certificates.ps1 -OutDir .\certs
```

**Linux / macOS (Bash):**
```bash
./tools/generate_certificates.sh --out-dir ./certs
```

### Renew only the server certificate (no client update needed)
Keep your existing `ca.crt` and `ca.key` in the output directory and run:

```powershell
# Windows
.\tools\generate_certificates.ps1 -OutDir .\certs -RenewServerOnly
```
```bash
# Linux / macOS
./tools/generate_certificates.sh --out-dir ./certs --renew-server-only
```

## Tests
Enable `NETWORKING_BUILD_TESTS` to build the self-contained `NetworkingTest` executable (generates throwaway test certificates at runtime in a temp folder and cleans them up automatically):

```powershell
cmake -S . -B build -DNETWORKING_BUILD_TESTS=ON
cmake --build build --target NetworkingTest
ctest --test-dir build --output-on-failure
```
