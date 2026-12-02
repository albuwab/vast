# Prototypes

The original sketches this project grew out of, kept for reference. They
are not built or tested (this directory has its own `go.mod` so the main
module ignores it). WireGuard `.conf` files with private keys were left out
on purpose.

| File | What it is |
|---|---|
| `gandolf.sh`, `g-client.sh` | Bash + openssl server/client: one rotating address on `eth0`, rotation paused while a handshake is fresh |
| `gandolf.go` | Go server: per-peer secrets, 3-step window, handshake-based locking |
| `client-gandolf.go` | Go client: follows the current step's address |
| `Dockerfile.alpine` | First Alpine image |
| `notes.txt` | Docker network commands and the prompts that set the requirements |

Known problems that `vast` fixes are listed in the top-level README.
