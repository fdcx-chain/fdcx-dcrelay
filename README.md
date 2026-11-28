# fdcx-dcrelay

Joins two TLS connections that send the same one-time token, and passes a few kilobytes between
them. Two FearDC users who can not connect to each other (both passive, closed ports) check each
other's FDCX address through it, when a hub may have changed the address it passed on.

The relay stores nothing. Tokens and the bytes of a tunnel live only in memory while it runs. IP
addresses are kept in memory only for the limits below, never written. Once an hour it prints counts
(tunnels, unmatched, refused, bad, no handle, open), nothing about users. TLS sessions are not cached
and no session tickets are given, renegotiation is off.

## Protocol

1. Both clients connect with TLS and send `$FDCXR <token>|`, token is 32 lowercase hex characters.
   They got it from each other through the hub (`$FDCXR` command, see NMDC.txt, extension FDCX).
2. When the second one comes, both get `$FDCXR|`, then every byte goes to the other side.
3. Clients run the normal NMDC client to client handshake and send
   `$FDCX <address> <certificate> <signature>|`, the one who asked closes the connection, the relay
   closes the other side too. TLS ends at the relay, so each client proves its own client
   certificate: certificate is its DER, signature is SHA-256 with its key over
   `FDCX relay|<token>|<own nick>|<address>` with the nick in hub encoding (bytes of `$MyNick`),
   both base64 on one line. The other side
   checks the signature and pins the SHA-256 keyprint of that certificate, the same one a direct
   connection shows. An answer without good signature is no answer. The relay passes it unchanged.

Limits: TLS handshake and token in 10 s, the other side within 30 s, a tunnel lives 30 s and passes
at most 16 KB each way (never files), data from the first side before `$FDCXR|` closes the connection,
data of the second side right after its token goes into the tunnel (clients send nothing before
`$FDCXR|` anyway), 16 connections
and 120 new ones a minute per IP (IPv6 per /64), 64 connections and 480 new ones a minute per IPv6 /48,
64 connections per IPv4 /24, 256 per IPv6 /32, 4000 connections in all.

FearDC knows the keyprint of the relay certificate and talks only to a relay that has it.

## Build

Needs a C++17 compiler, CMake and OpenSSL (Debian/Ubuntu: `build-essential cmake libssl-dev`):

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

## Run

```text
fdcx-dcrelay -c <certificate> -k <key> [-p <port>] [-b <address>]
fdcx-dcrelay -c <certificate> --keyprint
```

- `-c`, `-k`: certificate and private key, PEM. A self-signed certificate is enough, clients check
  its keyprint, not a certificate authority. Keep the key readable only by the user that runs it.
- `-p`: listen port, default 4130.
- `-b`: listen address, default `::` (IPv6 and IPv4, only IPv4 on a box without IPv6), an IPv4
  address listens on IPv4 only.
- `--keyprint`: prints the keyprint of the certificate (`SHA256/...`) for clients and stops.

## License

MIT, see [LICENSE](LICENSE).
