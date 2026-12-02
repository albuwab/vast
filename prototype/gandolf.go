package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	TimeStep           = 30
	Iface              = "wg0"
	Prefix             = "fd00:db8:1234:5678::"
	HandshakeWindow   = 90   // Consider client active if handshake happened within 90 seconds
	ClientLockDuration = 2 * time.Hour // How long to lock a client's specific IP alias
)

type PeerConfig struct {
	PublicKey    string
	SharedSecret []byte
	AllowedIP    string // Client's fixed internal tunnel IP
}

type AddressManager struct {
	mu            sync.Mutex
	basePrefix    net.IP
	peers         map[string]PeerConfig // Keyed by WireGuard Public Key
	activeClients map[string]time.Time  // Tracks locked destination IPs and their expiry
	globalPool    map[string]bool       // Tracks all temporal IPs currently active on the interface
}

func NewAddressManager(prefixStr string) (*AddressManager, error) {
	_, ipNet, err := net.ParseCIDR(prefixStr + "/64")
	if err != nil {
		return nil, fmt.Errorf("invalid prefix: %v", err)
	}

	return &AddressManager{
		basePrefix:    ipNet.IP.Mask(net.CIDRMask(64, 128)),
		peers:         make(map[string]PeerConfig),
		activeClients: make(map[string]time.Time),
		globalPool:    make(map[string]bool),
	}, nil
}

// AddPeer registers a unique peer public key and secret pairing
func (am *AddressManager) AddPeer(pubKey, secret, allowedIP string) {
	am.mu.Lock()
	defer am.mu.Unlock()
	am.peers[pubKey] = PeerConfig{
		PublicKey:    pubKey,
		SharedSecret: []byte(secret),
		AllowedIP:    allowedIP,
	}
}

// GenerateIPv6HostID derives a client-specific 64-bit host ID using their unique secret
func (am *AddressManager) GenerateIPv6HostID(secret []byte, timestamp int64) net.IP {
	counter := timestamp / TimeStep
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, uint64(counter))

	h := hmac.New(sha256.New, secret)
	h.Write(buf)
	hash := h.Sum(nil)

	offset := hash[len(hash)-1] & 0x0f
	hostIDBytes := hash[offset : offset+8]

	fullIP := make(net.IP, 16)
	copy(fullIP[0:8], am.basePrefix[0:8])
	copy(fullIP[8:16], hostIDBytes)

	return fullIP
}

func (am *AddressManager) RunCommand(action, ip string) error {
	cmd := exec.Command("ip", "addr", action, fmt.Sprintf("%s/64", ip), "dev", Iface)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("failed to %s address %s: %v", action, ip, err)
	}
	return nil
}

// ReconcileInterfaces rotates the base listening pool for all peers and drops expired client locks
func (am *AddressManager) ReconcileInterfaces() {
	am.mu.Lock()
	defer am.mu.Unlock()

	now := time.Now().Unix()
	newExpectedPool := make(map[string]bool)

	// 1. Calculate the valid temporal IP blocks for every single configured peer
	for _, peer := range am.peers {
		prev := am.GenerateIPv6HostID(peer.SharedSecret, now-TimeStep).String()
		curr := am.GenerateIPv6HostID(peer.SharedSecret, now).String()
		next := am.GenerateIPv6HostID(peer.SharedSecret, now+TimeStep).String()

		newExpectedPool[prev] = true
		newExpectedPool[curr] = true
		newExpectedPool[next] = true
	}

	// 2. Ensure all newly required temporal pool addresses are plumbed onto the interface
	for ipStr := range newExpectedPool {
		if !am.globalPool[ipStr] {
			if err := am.RunCommand("add", ipStr); err == nil {
				fmt.Printf("[ROTATE] Added temporal interface IP for client: %s\n", ipStr)
			}
		}
	}

	// 3. Remove stale temporal pool addresses (unless pinned by an active client session)
	for oldIp := range am.globalPool {
		if !newExpectedPool[oldIp] {
			if _, locked := am.activeClients[oldIp]; !locked {
				fmt.Printf("[ROTATE] Removing out-of-window temporal IP: %s\n", oldIp)
				_ = am.RunCommand("del", oldIp)
			}
		}
	}
	am.globalPool = newExpectedPool

	// 4. Clean up expired active client locks
	currentTime := time.Now()
	for ipStr, expiry := range am.activeClients {
		if currentTime.After(expiry) {
			// Only physically delete the alias from the Linux interface if it isn't in the active rolling pool
			if !am.globalPool[ipStr] {
				fmt.Printf("[CLEANUP] Lock expired. Removing pinned client address: %s\n", ipStr)
				_ = am.RunCommand("del", ipStr)
			}
			delete(am.activeClients, ipStr)
		}
	}
}

// PollWireGuardHandshakes extracts active handshakes and locks specific peer IPs
func (am *AddressManager) PollWireGuardHandshakes() {
	out, err := exec.Command("wg", "show", Iface, "dump").Output()
	if err != nil {
		fmt.Printf("[WG-ERROR] Failed to execute wireguard dump: %v\n", err)
		return
	}

	lines := strings.Split(string(out), "\n")
	now := time.Now().Unix()

	for _, line := range lines {
		parts := strings.Split(line, "\t")
		if len(parts) != 9 {
			continue
		}

		pubKey := parts[0]
		handshakeTime, err := strconv.ParseInt(parts[4], 10, 64)
		if err != nil || handshakeTime == 0 {
			continue
		}

		// Check if this specific peer has an active handshake session
		if now-handshakeTime < HandshakeWindow {
			am.mu.Lock()
			peer, exists := am.peers[pubKey]
			if !exists {
				am.mu.Unlock()
				continue // Handshake detected for an unconfigured public key
			}

			// Derive exactly which temporal IPs belong to this peer right now
			prevIP := am.GenerateIPv6HostID(peer.SharedSecret, now-TimeStep).String()
			currIP := am.GenerateIPv6HostID(peer.SharedSecret, now).String()

			// Pin their specific target addresses so rotation doesn't sever their tunnel
			expiryTime := time.Now().Add(ClientLockDuration)
			if _, alreadyLocked := am.activeClients[currIP]; !alreadyLocked {
				fmt.Printf("[LOCK] Active handshake for peer %s. Pinning IP: %s\n", pubKey[:8], currIP)
			}
			
			am.activeClients[prevIP] = expiryTime
			am.activeClients[currIP] = expiryTime
			am.mu.Unlock()
		}
	}
}

func main() {
	manager, err := NewAddressManager(Prefix)
	if err != nil {
		fmt.Printf("Initialization error: %v\n", err)
		return
	}

	// Register unique clients with distinct cryptographic secrets
	manager.AddPeer("ClientA_Base64_WireGuard_PublicKey_Goes_Here=", "SECRET_KEY_FOR_PEER_A_HMAC256", "fd00:db8:1234:5678::10")
	manager.AddPeer("ClientB_Base64_WireGuard_PublicKey_Goes_Here=", "SECRET_KEY_FOR_PEER_B_HMAC256", "fd00:db8:1234:5678::20")

	fmt.Printf("Starting Per-Peer TOTP Engine on interface: %s\n", Iface)

	// Thread 1: Handles temporal rolling windows and cleanup routines
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		for range ticker.C {
			manager.ReconcileInterfaces()
		}
	}()

	// Thread 2: Rapidly polls WireGuard handshakes to find active peers
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		manager.PollWireGuardHandshakes()
	}
}

