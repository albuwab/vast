#!/bin/bash
WG_INTERFACE="wg0"
SERVER_PEER_PUBKEY="/JYlrClNgOAQUaGXC2RIPHiAt+bro3u0heN1KfLAtjE="
SERVER_PORT="51820"
IPV6_PREFIX="2001:db8:2:"
SECRET_HEX="1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
TIME_STEP=30

generate_totp_ipv6() {
    local epoch=$(date +%s)
    local step=$((epoch / TIME_STEP))
    local msg_hex=$(printf "%016x" "$step")
    local hmac_output=$(echo -n "$msg_hex" | xxd -r -p | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$SECRET_HEX" -hex | awk '{print $2}')
    local host_hex="${hmac_output: -16}"
    local host_part=$(echo "$host_hex" | sed 's/\(....\)\(....\)\(....\)\(....\)/\1:\2:\3:\4/')
    echo "${IPV6_PREFIX}:${host_part}"
}

CURRENT_ENDPOINT=""
wg-quick up wg0
while true; do
    TARGET_IP=$(generate_totp_ipv6)
    TARGET_ENDPOINT="[${TARGET_IP}]:${SERVER_PORT}"
    # Pause rotation if client connected within the last 30 seconds                                                                                            
    if [ -d "/sys/class/net/$WG_INTERFACE" ]; then                                                                                                             
        LATEST_HANDSHAKE=$(wg show "$WG_INTERFACE" latest-handshakes | awk '{print $2}')                                                                       
        if [ -n "$LATEST_HANDSHAKE" ] && [ "$LATEST_HANDSHAKE" -ne 0 ]; then                                                                                   
            NOW=$(date +%s)                                                                                                                                    
            HANDSHAKE_AGE=$((NOW - LATEST_HANDSHAKE))                                                                                                          
            if [ "$HANDSHAKE_AGE" -lt 180 ]; then                                                                                                     
                #echo "Client connected ($HANDSHAKE_AGE seconds ago). Skipping rotation."                                                                       
                # Logging should be added here
                sleep "$TIME_STEP"                                                                                                                             
                continue                                                                                                                                       
            fi                                                                                                                                                 
        fi                                                                                                                                                     
    fi
    if [ "$CURRENT_ENDPOINT" != "$TARGET_ENDPOINT" ]; then
        echo "Server IP rotated to: $TARGET_IP"
        # Update WireGuard configuration mapping
        wg set "$WG_INTERFACE" peer "$SERVER_PEER_PUBKEY" endpoint "$TARGET_ENDPOINT"
        wg syncconf "$WG_INTERFACE" <(wg showconf "$WG_INTERFACE")
        CURRENT_ENDPOINT=$TARGET_ENDPOINT
    fi
    sleep 15
done

