#!/bin/bash
WG_INTERFACE="wg0"
HOST_INTERFACE="eth0"
WG_PORT="51820"
IPV6_PREFIX="2001:db8:2:"
SECRET_HEX="1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
TIME_STEP=30]

generate_totp_ipv6() {
    local epoch=$(date +%s)
    local step=$((epoch / TIME_STEP))
    local msg_hex=$(printf "%016x" "$step")
    local hmac_output=$(echo -n "$msg_hex" | xxd -r -p | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$SECRET_HEX" -hex | awk '{print $2}')
    local host_hex="${hmac_output: -16}"
    local host_part=$(echo "$host_hex" | sed 's/\(....\)\(....\)\(....\)\(....\)/\1:\2:\3:\4/')
    echo "${IPV6_PREFIX}:${host_part}"
}

CURRENT_IP=""
while true; do
    # Pause rotation if client connected within the last 30 seconds
    if [ -d "/sys/class/net/$WG_INTERFACE" ]; then
        mapfile -t CONNECTED_HOSTS < <( wg show "$WG_INTERFACE" endpoints | awk '{print $2}' )
        if [ -n "$CONNECTED_HOSTS" ]; 
        LATEST_HANDSHAKE=$(wg show "$WG_INTERFACE" latest-handshakes | awk '{print $2}')
        if [ -n "$LATEST_HANDSHAKE" ] && [ "$LATEST_HANDSHAKE" -ne 0 ]; then
            NOW=$(date +%s)
            HANDSHAKE_AGE=$((NOW - LATEST_HANDSHAKE))
            if [ "$HANDSHAKE_AGE" -lt 180 ]; then
                echo "Client connected ($HANDSHAKE_AGE seconds ago). Skipping rotation."
                sleep "$TIME_STEP"
                continue
            fi
        fi
    fi

    TARGET_IP=$(generate_totp_ipv6)
    if [ "$CURRENT_IP" != "$TARGET_IP" ]; then
        echo "Rotating IP to: $TARGET_IP"
        # Update interface network engine
        if [ -n "$CURRENT_IP" ]; then
            ip -6 addr del "${CURRENT_IP}/64" dev "$HOST_INTERFACE" 2>/dev/null
        fi
        ip -6 addr add "${TARGET_IP}/64" dev "$HOST_INTERFACE"
        CURRENT_IP=$TARGET_IP
    fi
    sleep 5
done
