# msnpd

`msnpd` is a Go server emulator for MSN Messenger. It implements the legacy MSNP wire protocol with SQLite-backed accounts and contact lists. The repository also includes `msnp-capture`, a TCP proxy that records MSNP traffic for protocol analysis.

## Current support

| Area | Status |
| --- | --- |
| MSNP2/MSNP3 | Dispatch, notification, and switchboard login flow |
| MSNP4/MSNP5 | Version responses, user properties, paging and mobile-command frames |
| MSNP6 | Challenge-response authentication command support |
| MSNP7 | Contact groups and group-aware list synchronization |
| Accounts | SQLite storage, legacy salted MD5 authentication |
| Contacts | FL, AL, BL, and RL synchronization |
| Presence | Online states, initial presence, login and logout notifications |
| Messaging | Switchboard invitations and text message relay |
| Configuration | `config.yaml` |
| MSNP8 through MSNP21 | Planned |

## Build

```sh
go build ./cmd/msnpd
go build ./cmd/msnp-capture
```

## Run

```sh
./msnpd init
./msnpd user add -email alice@example.com -name Alice
./msnpd user add -email bob@example.com -name Bob
./msnpd serve
```

The add command prompts for each password without echoing it. For automation, pipe the password with `-password-stdin` instead of placing it in process arguments.

The default listeners are:

| Component | Address |
| --- | --- |
| Dispatch server | `127.0.0.1:1863` |
| Notification server | `127.0.0.1:1864` |
| Switchboard server | `127.0.0.1:1865` |

Set `public_host` in `config.yaml` to the address clients use to reach the server. The dispatch server refers clients to the notification and switchboard addresses through MSNP `XFR` responses.

## Capture MSNP traffic

Run the capture proxy between a client and a server:

```sh
./msnp-capture -listen 127.0.0.1:18630 -upstream 127.0.0.1:1863 -out capture.jsonl
```

The generated configuration binds these services to loopback. Edit `config.yaml` and set `public_host` plus the listener addresses explicitly before exposing the server to other machines.

Point the client or a client redirector at `127.0.0.1:18630`. Each protocol frame is appended to `capture.jsonl` with its direction, command line, payload length, and printable payload text. Captures can contain credentials, display names, and messages, so the output file is created with owner-only permissions.

## Test

```sh
go test ./...
```

The integration tests start all three server components, log in users across MSNP2 through MSNP7, synchronize contacts and groups, verify challenge responses and user properties, open a switchboard session, and relay a message.

## Security

MSNP2 and MSNP3 use the legacy MD5 password exchange. Passwords are stored as salted legacy MD5 hashes because those protocol versions require server-side verification of that exchange. Use this server only on trusted networks or behind a private network boundary.
