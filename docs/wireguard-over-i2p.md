# WireGuard over I2P using the Onramp Library

This guide explains how to run WireGuard over the I2P anonymizing network using the `onramp` library (from `github.com/go-i2p/onramp`).

## Overview

WireGuard is a UDP-based VPN protocol. To run it over I2P, you need to:

1. Create a custom `Bind` implementation that uses I2P datagrams instead of regular UDP
2. Use the SAM (Simple Anonymous Messaging) protocol via the `sam3` library (which `onramp` wraps)
3. Replace IP:port endpoints with I2P destinations (`.b32.i2p` addresses)

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                     WireGuard Device                            │
├─────────────────────────────────────────────────────────────────┤
│                    Custom I2P Bind                              │
│  (implements conn.Bind interface)                               │
├─────────────────────────────────────────────────────────────────┤
│                    onramp.Garlic                                │
│  (DatagramSession via ListenPacket)                             │
├─────────────────────────────────────────────────────────────────┤
│                   sam3.DatagramSession                          │
│  (implements net.PacketConn)                                    │
├─────────────────────────────────────────────────────────────────┤
│                    I2P Router (SAM Bridge)                      │
│  (default: 127.0.0.1:7656)                                      │
└─────────────────────────────────────────────────────────────────┘
```

## Prerequisites

1. **I2P Router**: You need a running I2P router with SAM enabled (default port 7656)
2. **Go 1.21+**: For building the code
3. **Dependencies**:
   ```bash
   go get github.com/go-i2p/onramp
   go get github.com/go-i2p/sam3
   go get github.com/go-i2p/i2pkeys
   ```

## Implementation

### Step 1: Create the I2P Endpoint Type

The WireGuard `Endpoint` interface needs to be implemented for I2P addresses:

```go
package i2pbind

import (
    "net/netip"
    
    "github.com/go-i2p/i2pkeys"
)

// I2PEndpoint wraps an I2P destination address
type I2PEndpoint struct {
    dest i2pkeys.I2PAddr
    src  i2pkeys.I2PAddr // optional source for sticky routing
}

func (e *I2PEndpoint) ClearSrc() {
    e.src = ""
}

func (e *I2PEndpoint) SrcToString() string {
    return string(e.src)
}

func (e *I2PEndpoint) DstToString() string {
    return e.dest.Base32()
}

func (e *I2PEndpoint) DstToBytes() []byte {
    // Used for MAC2 cookie calculations
    // Return the destination hash for I2P
    return []byte(e.dest.DestHash().Hash())
}

func (e *I2PEndpoint) DstIP() netip.Addr {
    // I2P doesn't use IPs, but WireGuard needs this for some internal logic
    // Return a dummy address that indicates "not IPv4/IPv6"
    // This is a workaround - you may need to modify WireGuard code
    return netip.Addr{}
}

func (e *I2PEndpoint) SrcIP() netip.Addr {
    return netip.Addr{}
}
```

### Step 2: Create the I2P Bind Implementation

```go
package i2pbind

import (
    "errors"
    "net"
    "sync"

    "github.com/go-i2p/i2pkeys"
    "github.com/go-i2p/onramp"
    "github.com/go-i2p/sam3"
    "golang.zx2c4.com/wireguard/conn"
)

// I2PBind implements conn.Bind for I2P transport
type I2PBind struct {
    mu              sync.Mutex
    garlic          *onramp.Garlic
    datagramSession *sam3.DatagramSession
    closed          bool
}

// NewI2PBind creates a new I2P-based Bind
func NewI2PBind(name string) *I2PBind {
    return &I2PBind{
        garlic: &onramp.Garlic{},
    }
}

func (b *I2PBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
    b.mu.Lock()
    defer b.mu.Unlock()

    if b.datagramSession != nil {
        return nil, 0, conn.ErrBindAlreadyOpen
    }

    // Get a PacketConn (DatagramSession) from onramp
    // The "udp" or "dg" argument tells it to use datagrams
    packetConn, err := b.garlic.ListenPacket()
    if err != nil {
        return nil, 0, err
    }

    // Type assert to get the DatagramSession
    ds, ok := packetConn.(*sam3.DatagramSession)
    if !ok {
        packetConn.Close()
        return nil, 0, errors.New("expected DatagramSession from ListenPacket")
    }
    b.datagramSession = ds

    // Create the receive function
    recvFunc := b.makeReceiveFunc()

    // Port is not meaningful for I2P, return 0
    return []conn.ReceiveFunc{recvFunc}, 0, nil
}

func (b *I2PBind) makeReceiveFunc() conn.ReceiveFunc {
    return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (n int, err error) {
        b.mu.Lock()
        ds := b.datagramSession
        b.mu.Unlock()

        if ds == nil {
            return 0, net.ErrClosed
        }

        // I2P datagrams can be up to 31KB
        // Read one datagram at a time (I2P doesn't support batching like UDP GSO)
        data, addr, err := ds.ReadFrom(packets[0])
        if err != nil {
            return 0, err
        }

        sizes[0] = data
        
        // Convert the I2P address to our endpoint type
        i2pAddr, ok := addr.(i2pkeys.I2PAddr)
        if !ok {
            return 0, errors.New("unexpected address type from I2P")
        }
        
        eps[0] = &I2PEndpoint{dest: i2pAddr}
        return 1, nil
    }
}

func (b *I2PBind) Close() error {
    b.mu.Lock()
    defer b.mu.Unlock()

    if b.closed {
        return nil
    }
    b.closed = true

    var err error
    if b.datagramSession != nil {
        err = b.datagramSession.Close()
        b.datagramSession = nil
    }
    if b.garlic != nil {
        b.garlic.Close()
    }
    return err
}

func (b *I2PBind) SetMark(mark uint32) error {
    // I2P doesn't support socket marks - this is a no-op
    return nil
}

func (b *I2PBind) Send(bufs [][]byte, endpoint conn.Endpoint) error {
    b.mu.Lock()
    ds := b.datagramSession
    b.mu.Unlock()

    if ds == nil {
        return net.ErrClosed
    }

    i2pEp, ok := endpoint.(*I2PEndpoint)
    if !ok {
        return conn.ErrWrongEndpointType
    }

    // Send each buffer as a separate datagram
    // Note: I2P datagrams max out at ~31KB
    for _, buf := range bufs {
        if len(buf) > 31*1024 {
            return errors.New("datagram too large for I2P (max 31KB)")
        }
        _, err := ds.WriteTo(buf, i2pEp.dest)
        if err != nil {
            return err
        }
    }
    return nil
}

func (b *I2PBind) ParseEndpoint(s string) (conn.Endpoint, error) {
    // Parse I2P address (e.g., "abc123...xyz.b32.i2p")
    addr, err := i2pkeys.NewI2PAddrFromString(s)
    if err != nil {
        return nil, err
    }
    return &I2PEndpoint{dest: addr}, nil
}

func (b *I2PBind) BatchSize() int {
    // I2P doesn't support batching like UDP GSO
    return 1
}

// LocalAddress returns this node's I2P destination address
func (b *I2PBind) LocalAddress() (string, error) {
    b.mu.Lock()
    defer b.mu.Unlock()

    if b.datagramSession == nil {
        return "", errors.New("bind not open")
    }
    
    return b.datagramSession.LocalI2PAddr().Base32(), nil
}
```

### Step 3: Using the I2P Bind with WireGuard

```go
package main

import (
    "log"
    "os"
    "os/signal"
    "syscall"

    "golang.zx2c4.com/wireguard/device"
    "golang.zx2c4.com/wireguard/tun/netstack"
    
    "your-module/i2pbind"
)

func main() {
    // Create a userspace network stack (netstack) TUN
    // This avoids needing root privileges for a real TUN device
    tun, tnet, err := netstack.CreateNetTUN(
        []netip.Addr{netip.MustParseAddr("10.0.0.2")},
        []netip.Addr{netip.MustParseAddr("8.8.8.8")},
        1420, // MTU - reduced for I2P overhead
    )
    if err != nil {
        log.Fatalf("Failed to create TUN: %v", err)
    }

    // Create the I2P bind
    bind := i2pbind.NewI2PBind("wireguard-i2p")

    // Create logger
    logger := device.NewLogger(device.LogLevelVerbose, "(wg-i2p) ")

    // Create WireGuard device
    dev := device.NewDevice(tun, bind, logger)

    // Get our I2P address (after bind is opened by device)
    localAddr, err := bind.LocalAddress()
    if err == nil {
        log.Printf("Our I2P address: %s", localAddr)
    }

    // Configure the device via UAPI
    // Note: Endpoints are I2P addresses, not IP:port
    config := `private_key=<your-base64-private-key>
public_key=<peer-base64-public-key>
allowed_ip=0.0.0.0/0
endpoint=<peer-i2p-address>.b32.i2p
persistent_keepalive_interval=25
`
    
    err = dev.IpcSet(config)
    if err != nil {
        log.Fatalf("Failed to configure device: %v", err)
    }

    // Bring up the device
    err = dev.Up()
    if err != nil {
        log.Fatalf("Failed to bring up device: %v", err)
    }

    log.Println("WireGuard over I2P is running!")

    // Wait for shutdown signal
    sigCh := make(chan os.Signal, 1)
    signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
    <-sigCh

    dev.Close()
}
```

## Important Considerations

### 1. Endpoint Format Changes

WireGuard normally uses `IP:port` for endpoints. With I2P, you use `.b32.i2p` addresses:
- Normal: `192.168.1.1:51820`
- I2P: `abc123def456...xyz.b32.i2p`

### 2. MTU Considerations

I2P adds overhead, so reduce MTU:
- Standard WireGuard: 1420 bytes
- Over I2P: Consider 1200-1300 bytes to account for I2P tunnel overhead

### 3. Latency

I2P has significantly higher latency than direct UDP:
- Typical I2P latency: 500ms - 2s
- Consider increasing WireGuard handshake timeouts

### 4. Datagram Size Limits

I2P datagrams are limited to ~31KB. WireGuard packets are typically small (up to MTU), so this shouldn't be an issue.

### 5. No IP-based Routing

Since I2P doesn't use IP addresses, some WireGuard internals that depend on `DstIP()` may need modification. The implementation above returns empty `netip.Addr{}` as a workaround.

### 6. Key Exchange Out-of-Band

You'll need to exchange:
- WireGuard public keys (as usual)
- I2P destination addresses (`.b32.i2p`) instead of IP addresses

## Alternative: Using onramp's Simpler API

For simpler use cases, you can use onramp's high-level functions:

```go
import "github.com/go-i2p/onramp"

// Simple dial to an I2P destination
conn, err := onramp.Dial("i2p", "target.b32.i2p")

// Simple listen
listener, err := onramp.Listen("i2p", "myservice")
```

However, WireGuard specifically needs the `net.PacketConn` interface (datagrams), which requires using `Garlic.ListenPacket()` or working directly with `sam3.DatagramSession`.

## Testing

1. **Start your I2P router** with SAM enabled
2. **Run two instances** of the WireGuard-I2P application
3. **Exchange I2P addresses** and WireGuard public keys
4. **Configure each peer** to know about the other
5. **Test connectivity** using the netstack TUN

## Troubleshooting

- **"Failed to create SAM session"**: Ensure I2P router is running with SAM on port 7656
- **High packet loss**: I2P datagrams aren't guaranteed; consider using streaming for reliability-critical applications
- **Slow handshakes**: Normal for I2P; the initial tunnel setup takes time

## References

- [onramp library](https://github.com/go-i2p/onramp)
- [sam3 library](https://github.com/go-i2p/sam3)
- [I2P SAM Protocol](https://geti2p.net/en/docs/api/samv3)
- [WireGuard Protocol](https://www.wireguard.com/protocol/)
