// Command vast is a WireGuard endpoint that hides in IPv6 address space.
//
//	vast server  -config server.json   run the server daemon
//	vast client  -config client.json   run a client daemon
//	vast genconf -out dir -peers a,b   generate matched keys and configs
//	vast derive  -secret HEX -prefix P print the current derived addresses
//	vast status  [server|client]       print a running daemon's state
package main

import (
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"vast/internal/config"
	"vast/internal/totp"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "server":
		err = cmdServer(args)
	case "client":
		err = cmdClient(args)
	case "genconf":
		err = cmdGenconf(args)
	case "derive":
		err = cmdDerive(args)
	case "status":
		err = cmdStatus(args)
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", cmd)
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "vast:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: vast <command> [flags]

commands:
  server   run the server daemon           (vast server -config server.json)
  client   run a client daemon             (vast client -config client.json)
  genconf  generate keys and configs       (vast genconf -out ./conf -peers alice,bob)
  derive   print derived addresses         (vast derive -secret HEX -prefix fd00::/64)
  status   print a running daemon's state  (vast status server)
`)
}

func newLogger(debug bool) *slog.Logger {
	level := slog.LevelInfo
	if debug {
		level = slog.LevelDebug
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
}

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func cmdGenconf(args []string) error {
	fs := flag.NewFlagSet("genconf", flag.ExitOnError)
	out := fs.String("out", "conf", "output directory")
	peers := fs.String("peers", "alice,bob", "comma-separated peer names")
	ep := fs.String("endpoint-prefix", "fd00:7a57::/64", "underlay prefix the server's endpoint addresses are drawn from")
	tp := fs.String("tunnel-prefix", "fd00:5a57:1::/64", "prefix used inside the tunnel")
	step := fs.Duration("step", 30*time.Second, "time step")
	port := fs.Int("port", 51820, "WireGuard listen port")
	underlay := fs.String("underlay", "eth0", "server uplink interface")
	fs.Parse(args)

	epP, err := netip.ParsePrefix(*ep)
	if err != nil {
		return err
	}
	tpP, err := netip.ParsePrefix(*tp)
	if err != nil {
		return err
	}
	srv, clients, err := config.Generate(config.GenerateOptions{
		Peers:          splitNames(*peers),
		EndpointPrefix: epP,
		TunnelPrefix:   tpP,
		TimeStep:       *step,
		ListenPort:     *port,
		Underlay:       *underlay,
	})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		return err
	}
	if err := config.WriteJSON(filepath.Join(*out, "server.json"), srv); err != nil {
		return err
	}
	for name, c := range clients {
		if err := config.WriteJSON(filepath.Join(*out, name+".json"), c); err != nil {
			return err
		}
	}
	fmt.Printf("wrote server.json and %d client configs to %s\n", len(clients), *out)
	return nil
}

func splitNames(s string) []string {
	var out []string
	for _, n := range strings.Split(s, ",") {
		if n = strings.TrimSpace(n); n != "" {
			out = append(out, n)
		}
	}
	return out
}

func cmdDerive(args []string) error {
	fs := flag.NewFlagSet("derive", flag.ExitOnError)
	secret := fs.String("secret", "", "shared secret, hex")
	prefix := fs.String("prefix", "fd00:7a57::/64", "endpoint prefix")
	step := fs.Duration("step", 30*time.Second, "time step")
	at := fs.Int64("at", 0, "unix time to derive for (default now)")
	window := fs.Int("window", 1, "steps either side to print")
	fs.Parse(args)

	key, err := hex.DecodeString(*secret)
	if err != nil {
		return fmt.Errorf("secret: %w", err)
	}
	p, err := netip.ParsePrefix(*prefix)
	if err != nil {
		return err
	}
	d, err := totp.New(p, key, *step)
	if err != nil {
		return err
	}
	now := time.Now()
	if *at != 0 {
		now = time.Unix(*at, 0)
	}
	c := d.Counter(now)
	for i := -*window; i <= *window; i++ {
		n := int64(c) + int64(i)
		if n < 0 {
			continue
		}
		mark := " "
		if i == 0 {
			mark = "*"
		}
		fmt.Printf("%s counter=%d %s\n", mark, n, d.AddressAt(uint64(n)))
	}
	return nil
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	file := fs.String("file", "", "state file (default depends on role)")
	fs.Parse(args)
	path := *file
	if path == "" {
		role := "server"
		if fs.NArg() > 0 {
			role = fs.Arg(0)
		}
		switch role {
		case "server", "client":
			path = "/run/vast/" + role + "-state.json"
		default:
			return fmt.Errorf("role must be server or client, not %q", role)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(b)
	return err
}
