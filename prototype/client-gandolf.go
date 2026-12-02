package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"os/exec"
	"time"
)

const (
	TimeStep       = 30
	InterfaceName  = "wg0"
	ServerPeerKey  = "SERVER_PUBLIC_WIREQUARD_KEY_HERE="
	ServerBasePort = "51820"
	ServerPrefix   = "fd00:db8:1234:5678::" // Must match server prefix
	SharedSecret   = "SECRET_KEY_FOR_PEER_A_HMAC256" // Client's unique secret
)

// GenerateServerIPv6 derives the exact temporal IPv6 the server is listening on
func GenerateServerIPv6(secret []byte, prefixStr string, timestamp int64) (string, error) {
	_, ipNet, err := net.ParseCIDR(prefixStr + "/64")
	if err != nil {
		return "", err
	}
	basePrefix := ipNet.IP.Mask(net.CIDRMask(64, 128))

	counter := timestamp / TimeStep
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, uint64(counter))

	h := hmac.New(sha256.New, secret)
	h.Write(buf)
	hash := h.Sum(nil)

	offset := hash[len(hash)-1] & 0x0f
	hostIDBytes := hash[offset : offset+8]

	fullIP := make(net.IP, 16)
	copy(fullIP[0:8], basePrefix[0:8])
	copy(fullIP[8:16], hostIDBytes)

	return fullIP.String(), nil
}

// UpdateWireGuardEndpoint swaps the endpoint destination dynamically
func UpdateWireGuardEndpoint(serverIP string) error {
	endpoint := fmt.Sprintf("[%s]:%s", serverIP, ServerPeerKey)
	
	// Command syntax: wg set <interface> peer <public-key> endpoint [<ip>]:port
	cmd := exec.Command("wg", "set", InterfaceName, "peer", ServerPeerKey, "endpoint", endpoint)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("failed to execute wg set: %v", err)
	}
	return nil
}

func main() {
	secretBytes := []byte(SharedSecret)
	var lastAssignedIP string

	fmt.Printf("Starting WireGuard TOTP Endpoint Sync for %s...\n", InterfaceName)

	// High frequency checking to trap the exact 30-second window transition early
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		now := time.Now().Unix()
		
		// Target the *current* time window address
		currentServerIP, err := GenerateServerIPv6(secretBytes, ServerPrefix, now)
		if err != nil {
			fmt.Printf("[ERROR] Calculating IPv6 failed: %v\n", err)
			continue
		}

		// Only trigger the OS routing subsystem if the TOTP step has actually advanced
		if currentServerIP != lastAssignedIP {
			fmt.Printf("[SYNC] Time step rotated. Updating endpoint to: %s\n", currentServerIP)
			if err := UpdateWireGuardEndpoint(currentServerIP); err != nil {
				fmt.Printf("[ERROR] Live endpoint swap failed: %v\n", err)
			} else {
				lastAssignedIP = currentServerIP
			}
		}
	}
}

