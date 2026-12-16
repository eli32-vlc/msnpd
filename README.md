# msnpd

`msnpd` is a Go server emulator for MSN Messenger. It implements the legacy MSNP wire protocol with SQLite-backed accounts and contact lists. The repository also includes `msnp-capture`, a proxy that records MSNP and HTTP/HTTPS service traffic for protocol analysis.

## Current support

| Area | Status |
| --- | --- |
| MSNP2/MSNP3 | Dispatch, notification, and switchboard login flow with MD5 and MSNP2 CTP authentication |
| MSNP4/MSNP5 | Version responses, user properties, paging and mobile-command frames |
| MSNP6 | Challenge-response authentication command support |
| MSNP7 | Contact groups and group-aware list synchronization |
| MSNP8/MSNP9 | Passport1.4/TWN login, client capabilities, and display objects |
| MSNP10 | Migrated GUID address-book sync, `ADC`/`REM` contact and group operations, persistent `SBP` contact properties, MNI mobile-network synchronization, and friendly-name properties |
| MSNP11 | Advanced challenge responses, `UUX`/`UBX` presence XML, `GCF`, and telephone contacts |
| MSNP12 | Network IDs in synchronized contacts, `LKP`, and switchboard capabilities |
| MSNP13 | Notification-layer policy frames, reworked referrals, `ADL`/`RML`, `UUN`/`UBN` relay, SOAP address-book synchronization/mutations, independent contact resources and favorite groups, dynamic-item synchronization/mutations, mutual-contact discovery, rich contact profiles, Pending List state, SharingService namespaces and memberships, ProfileExpression roles, circle blocking, and OimWS offline-message storage |
| MSNP14 | Network-ID presence frames, extended referrals, MSNP14 challenge keys, and multi-domain/multi-contact local `FQY` responses |
| MSNP15 | SSO/RST proof-key authentication, MSNP15 challenge keys, OimWS `Store2`, SchematizedStore roaming profiles/user tiles, and Windows Live Messenger 8.1 version responses |
| MSNP16 | MPOP endpoint login, endpoint-aware presence XML and switchboards, extended capabilities, endpoint-targeted `UUN`, `VAS`, HTTP Gateway transport with `WEB` authentication, configurable endpoint limits, and Windows Live Messenger 8.5 version responses |
| MSNP17 | MSNP16-compatible fallback negotiation, MPOP behavior, and presence framing |
| MSNP18 | Network-ID-prefixed presence identities, asynchronous initial presence, MSNP18 challenge key, WLM 2009 version responses, SOAP 1.2 `RST2` authentication, paged address-book bootstrap, circle creation/invitation/roster synchronization, signed CircleTickets with circle memberships, circle `NFY` roster/property bootstrap and presence, circle property mutation and messaging, and offline-message storage, notification, retrieval, read state, and deletion |
| MSNP19/MSNP20 | MSNP18-compatible fallback negotiation and behavior |
| MSNP21 | WLM 2011 version negotiation, transfer-count cookies, challenge login, `PUT` user presence/publications, endpoint signout, `NFY` user presence, direct endpoint-targeted and multiparty `SDG` messaging, bidirectional pre-MSNP21 switchboard interoperability for direct and multiparty text/typing/nudges/winks/custom emoticons with automatic group migration, P2P/TURN signal/data bridge relay, address-book synchronization signal bridging, endpoint message synchronization, extended personal/endpoint presence metadata, temporary-group invitations/rosters, and text offline-message storage |
| MSNP22 | Windows 8 gateway dialect negotiation, modern `MBI_KEY` SSO policy selection, gateway `WEB` authentication, and MSNP21-compatible presence/messaging behavior |
| MSNP24/25 | Initial Outlook.com gateway dialect: strict payload headers, optional raw-TLS gateway transport, `CNT` version 1/2 connection negotiation, cookie-based `ATH` authentication and refresh, endpoint `BND` registration, MSNP11-compatible `MSGR\CHALLENGE` login completion, presence publication/notification translation, direct `SDG` messaging, server-generated message metadata, subscription/endpoint command acknowledgement, persistent cloud-history synchronization for recent conversations and per-conversation messages, and version-2 cloud threads with creation, membership/role/topic mutation, member removal, activity notifications, thread messaging, thread history, `GET MSGR\THREADS` synchronization, Skype Web token/profile/contact-list/contact-mutation APIs, legacy Skype-name `/login/skypetoken` REST authentication, cloud media object sharing, conversation consumption horizons, and Hotmail notification subscriptions |
| Accounts | SQLite storage, legacy salted MD5 authentication, web registration, and password management |
| Contacts | FL, AL, BL, RL, and PL synchronization |
| Presence | Online states, initial presence, login and logout notifications |
| Messaging | Switchboard invitations and text message relay |
| Configuration | `config.yaml` |

MSNP10 through MSNP12 use the migrated address-book wire format (`ABCHMigrated: 1`), including contact GUIDs, group GUIDs, and ISO-8601 synchronization versions. The MSNP13 SOAP services support full and delta-sync `ABFindAll`, `ABFindContactsPaged`, `ABFindByContacts`, `FindMembership`, and `FindMembershipByRole` responses with deterministic GUIDs and CIDs, contact/group deletion tombstones, membership deletion tombstones, core contact/group/Allow/Block mutations, modern `CreateContact`/`ManageWLConnection`/`BreakConnection`/`DeleteContact` connection management with independent contact-resource deletion, `ABFind`/`ABAdd`/`ABUpdate`/`ABDelete`, rich contact-profile fragments, MPOP privacy annotations, and server-side Pending List invitations and resolution. Legacy service commands include `URL` browser launches through `md5auth.srf`/`sha1auth.srf`, `GSB`, `IMS`, `PGD` mobile paging, `CVQ` compatibility, and `FND` removal errors. Legacy web companions include MsgrConfig, local tab/portal pages, text advertisements, `meen` redirection, and legacy telemetry upload acceptance. MSNP16 currently covers TCP/SSO MPOP and the HTTP Gateway transport with `WEB` authentication; spam-vote enforcement is not implemented yet; server-initiated MPOP endpoint transfers (`XFR NS` with the `M` flag and hop-count cookie) are implemented as a documented reconstruction behind `mpop_overflow_transfer` — the original trigger conditions are undocumented. MSNP18 currently covers core notification framing, `RST2` including signed and encrypted IdentityCRL renewal responses, `ABFindContactsPaged` bootstrap, signed CircleTicket validation, circle creation/invitation/acceptance, circle SOAP rosters, circle-mode `ADL` subscriptions, circle `NFY` roster/property/presence notifications, circle `PUT` property updates, `SDG` circle messaging, and circle exit through `BreakConnection` with `NFY DEL` notifications. MSNP19 and MSNP20 are accepted as MSNP18-compatible fallback dialects. MSNP21 currently covers core notification interoperability: transfer-count cookies, user publications through `PUT`, user-presence `NFY` frames, endpoint signout through `DEL`, direct user `SDG` messaging with endpoint targeting, P2P `Signal/P2P` and binary `Data` bridge relay, endpoint self-synchronization, temporary-group creation/invitation/join/leave, multiparty roster bootstrap and `SDG` fanout, offline storage for text messages, and switchboard interoperability with pre-MSNP21 clients for direct and multiparty text, typing notifications, nudges, winks, and custom emoticons, including automatic migration of legacy group chats to temporary multiparty groups. Modern companion services include the Windows Live Directory SOAP profile service, WhatsUp privacy-filtered personal-status/profile-photo activities and feed endpoint, and the Live Atom personal-status endpoint, each using its own Passport token domain. MSNP21 federation gateways are not implemented because this server has no external network to federate with. Offline-message storage and retrieval are implemented through the OimWS `Store`/`Store2` SOAP endpoint, MSNP18 `UUM` messages, MSNP21 direct text `SDG` messages, and the RSI SOAP inbox. SchematizedStore additionally supports persistent `ProfilePhoto` relationships and both modern and legacy user-tile document creation flows. Account self-service is available through `/signup` and `/account/profile`, with sign-up rate limiting and the `signup_enabled` configuration switch.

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

The add command prompts for each password without echoing it. For automation, pipe the password with `-password-stdin` instead of placing it in process arguments. Users can also register through `/signup` and change passwords through `/account/profile` on the HTTP authentication listener when `signup_enabled` is enabled.

The default listeners are:

| Component | Address |
| --- | --- |
| Dispatch server | `127.0.0.1:1863` |
| Notification server | `127.0.0.1:1864` |
| Switchboard server | `127.0.0.1:1865` |
| Passport HTTP auth, MsgrConfig, companion SOAP services, Skype Web APIs, Skype cloud media objects (ASM), and HTTP Gateway | `127.0.0.1:1866` |
| IRC frontend (optional, `irc_addr`) | disabled |
| YMSG (Yahoo Messenger) frontend (optional, `ymsg_addr`) | disabled |

Set `public_host` in `config.yaml` to the address clients use to reach the server. The dispatch server refers clients to the notification and switchboard addresses through MSNP `XFR` responses, and logged-in clients can request notification-server re-referrals with `XFR NS`. MSNP8 through MSNP12 clients also need access to the Passport HTTP auth listener. HTTP Gateway clients use `/gateway/gateway.dll` on the same listener for notification and switchboard transport, including the initial MSNP24/25 `CNT`/`ATH`/`BND` web-client bind flow. Native MSNP24/25 clients can also use the optional raw-TLS gateway listener configured with `msnp24_tls_addr`, `msnp24_tls_cert`, and `msnp24_tls_key`. Version-aware client bootstrap configuration is available through `/Config/MsgrConfig.asmx` using either the documented SOAP action or query parameters. SchematizedStore roaming profiles, shared roaming resources, and user tiles are available through `/storageservice/SchematizedStore.asmx`, with public static and small tile images under `/storage/usertile/`. Directory profiles are available through `/profile/profile.asmx`, WhatsUp through `/whatsnew/whatsnewservice.asmx`, and Live Atom status updates through `/Users({cid})/Status`. When a reverse proxy rewrites `Host` or terminates TLS on a different public endpoint, set `http_auth_public_url` to the absolute HTTP or HTTPS origin clients use, such as `https://messenger.example.com`. If capture proxies or port-forwarding occupy the public MSNP ports while the real listeners use different ports, set `dispatch_public_addr`, `notification_public_addr`, and `switchboard_public_addr` to the client-facing `host:port` values used in referrals. MSNP8 through MSNP14 use the Passport1.4 Nexus `/rdr/pprdr.asp` and `/login2.srf` endpoints with a Passport-shaped TWN challenge, while MSNP11 and MSNP12 can also use the SOAP `/RST.srf` endpoint. Browser Passport sign-in uses `/login.srf` and posts to `/ppsecure/post.srf`, issuing `MSPAuth`, `MSPProf`, `MSPSec`, `WLSSC`, and `RPSTAuth` cookies for web and gateway authentication. The modern `/oauth20_authorize.srf`, `/oauth20_desktop.srf`, and `/oauth20_token.srf` flow issues scope-audience access tokens and refresh tokens; MSNP24/25 `ATH` accepts those tokens as `ssl-compact-ticket` credentials in addition to gateway cookie authentication. Skype-compatible web clients can exchange a `service::skype.com::MBI_SSL` access token through `/rps/skypetoken` and use the resulting `X-Skypetoken` credential for `/users/self/profile`, `/users/{user}/profile/public`, and `/contacts/v2/users/{user}/contacts`. Ordinary `CVR` responses echo the client-supplied version as current/latest/minimum to avoid false update prompts, while `MSGSTRST` requests receive the historical patch-download response. Set `mpop_endpoint_limit` to control how many simultaneous MSNP16+ endpoints an account may have; `0` disables the limit. Because original clients expect Microsoft HTTPS endpoints, use a TLS-terminating reverse proxy, hosts/DNS redirection, or a patched client for real-client interoperability. If `ppcrlconfig_file` is configured, `/ppcrlconfig.bin` and `/ppcrlconfig600.bin` serve that administrator-supplied signed IdentityCRL configuration blob for original msidcrl clients; the blob is not generated or redistributed by msnpd. Non-loopback Passport listeners refuse to start unless `http_auth_tls_cert` and `http_auth_tls_key` are configured.

Optional non-MSN frontends share the same accounts: set `irc_addr` (for example `127.0.0.1:6667`) to let standard IRC clients sign in with the account email and password and chat in server-local channels, and set `ymsg_addr` (for example `127.0.0.1:5050`) to serve the Yahoo Messenger YMSG protocol for dialects 9 through 16. The YMSG frontend implements the v1 challenge login (the password verifier is recorded when a password is set or first verified), buddy list sync with groups, presence with custom/away messages, instant and offline messaging, typing notifications, contact requests, conference chats, and contact, ignore-list, and group management; a user's Yahoo ID is the local part of their account email. YMSG conferencing (invite/join/decline/leave/group messaging), contact-request notifications and denial, single-session enforcement, and peer-to-peer packet relay, HTTP file-transfer fallback (upload notification, one-shot download), Yahoo Insider /ycontent settings synchronization (system/filter/chatcat documents plus read-only address-book records), chat ad placeholder endpoints, rd.yahoo-style redirects, and the historical fallback port listeners (20/23/25/119/8001/8002) are implemented; and chat rooms are implemented from the pidgin protocol evidence in both transports: pager-mode chat (services 0x96-0xa1 with the real key layout — 104=room, 109=member, 117=message) and the dedicated YCHT chat transport (protocol-sniffed on the shared fallback ports), plus display pictures/buddy icons (0xc2 upload through /notifyft, server-hosted image URLs, checksum broadcast redistribution, key-192 presence checksums, peer picture-info relay). Voice/video are implemented to the evidence limit: the videochat token flow (service 0x50, key 61 webcam token) and the voice (5000/5001) and video (5100) relay listeners exist, but the media formats themselves are undecodable. Cross-network federation is implemented for real: because msnpd hosts both the Messenger and Yahoo networks with unified accounts, the 2006-2009 Yahoo/Windows Live interoperability works end-to-end — presence crosses in both directions (pager statuses map onto MSNP presence and vice versa), and messages route across the bridge in both directions, with typing notifications translated, privacy allow-lists enforced on both sides, and undeliverable bridge messages falling back to the offline mailbox.

The MPOP endpoint-transfer trigger is a reconstruction — the original behavior is undocumented anywhere — and is documented as such. The IRC and YMSG frontends do not bridge into MSN/MSNP chats.

## Capture MSNP traffic

Run the capture proxy between a client and a server:

```sh
./msnp-capture -listen 127.0.0.1:18630 -upstream 127.0.0.1:1863 -out capture.jsonl
```

The generated configuration binds these services to loopback. Edit `config.yaml` and set `public_host` plus the listener addresses explicitly before exposing the server to other machines.

Point the client or a client redirector at `127.0.0.1:18630`. Each protocol frame is appended to `capture.jsonl` with its connection ID, client address, direction, command line, payload length, and printable payload text. Captures can contain credentials, display names, and messages, so the output file is created with owner-only permissions.

HTTP service traffic can be captured separately in reverse-proxy mode:

```sh
./msnp-capture -mode http -listen 127.0.0.1:8080 -upstream 127.0.0.1:1866 -out http-capture.jsonl
```

HTTP mode records request and response headers and bodies up to 1 MiB per message. TLS interception is available by supplying a certificate and private key that the client or test machine is configured to trust:

```sh
./msnp-capture -mode http -listen 127.0.0.1:8443 -upstream 127.0.0.1:1866 -tls-cert capture-cert.pem -tls-key capture-key.pem -out https-capture.jsonl
```

The capture proxy does not bypass certificate validation on the client. For original clients, install the capture certificate as trusted or use a client build/configuration that accepts it. TLS capture accepts TLS 1.0 and legacy RSA cipher suites needed by original clients while excluding RC4, and preserves the historical casing of `PassportURLs`, `WWW-Authenticate`, and `Authentication-Info` headers.

## Test

```sh
go test ./...
```

The integration tests start all server components, log in users across MSNP2 through MSNP22, synchronize contacts and groups, verify legacy and advanced challenge responses, user properties, Passport1.4, SOAP RST/RST2, signed/encrypted IdentityCRL renewal validation, and SSO proof-key authentication, capabilities, display objects and roaming-user-tile object fallback, presence XML, telephone contacts, network IDs, membership-list payloads, multi-target federated-contact queries, SOAP address-book bootstrap, delta synchronization, independent dynamic-item synchronization, tombstone, and mutation responses, membership synchronization, delta, and mutation responses, notification relay, MPOP endpoint data, endpoint-targeted notifications, spam votes, MSNP18 presence identity framing, signed CircleTicket authentication, circle creation/invitation/acceptance, circle SOAP and `NFY` rosters, circle presence/property updates, circle messaging and exit notifications, OimWS lock-key offline-message storage and RSI retrieval/read-state/deletion, MSNP21 user publications/presence, direct endpoint-targeted P2P, multiparty, legacy-switchboard interoperability, and offline `SDG` messaging, temporary-group invitation/roster/leave and legacy-group migration flows, open endpoint-aware switchboard sessions, data-message validation, notification-server referrals, HTTP Gateway notification/switchboard transport with legacy, MSNP22, MSNP24/25 challenge-authenticated bind/presence/direct messaging/cloud threads/history, and `WEB` login, MsgrConfig SOAP/query responses, HTTP/HTTPS capture transport, legacy tab/text-ad/portal companion endpoints, SchematizedStore profile/document/tile/relationship flows, modern SOAP contact connection management, account registration/password management, browser service authentication, legacy service commands, MSNP10-12 migrated GUID synchronization, rich legacy/MSNP21 message conversion, persistent contact properties, favorite groups, independent contact resources, dynamic items, mutual-contact discovery, selective contact lookup, role-filtered membership synchronization, namespace membership synchronization/mutations, ProfileExpression roles, circle membership blocking and delta synchronization, MPOP endpoint limits, address-book change notification bridging, address-book change notifications, extended MSNP21 personal/endpoint presence metadata, Directory/WhatsUp/Live Atom companion services including WhatsUp activity generation, Skype Web token/profile/contact-list APIs, and relay messages.

## Security

MSNP2 additionally accepts its historical plaintext CTP exchange, while MSNP2 and MSNP3 use the legacy MD5 password exchange. MSNP8 through MSNP14 use Passport authentication, while MSNP15 through MSNP22 use SOAP/RST SSO with proof-key validation, while MSNP24/25 gateway authentication uses browser Passport cookies; both send the password to the configured authentication endpoint before the server returns a token. Passwords are stored as salted legacy MD5 hashes because the legacy protocol requires server-side verification of that exchange. RST and RST2 issue separate compact tokens for each service domain: SSO proof-key tokens are valid only for MSNP15+ SSO login, messenger tokens are valid for TWN, RSI, and OimWS, and contacts tokens are valid for SOAP address-book ticket authentication, storage tokens are valid for SchematizedStore SOAP ticket authentication, WhatsUp, Directory, and RPST tokens are valid only for their respective modern services, and contacts, messenger, or storage tokens are valid for the MSPAuth cookie authentication accepted by their respective services. Use this server only on trusted networks or behind a private network boundary, and terminate Passport HTTPS at a trusted reverse proxy when exposing it to clients.
