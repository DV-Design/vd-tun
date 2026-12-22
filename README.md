# VD-TUN

A client that keeps several tunnel paths ready and uses whichever works in the current network.
Desktop (macOS, Windows) and Android.

- **Paths.** A signed profile lists the paths: [sing-box](https://github.com/SagerNet/sing-box) (Reality) and
  [Xray](https://github.com/XTLS/Xray-core) (XHTTP). The cores run as separate processes and the controller
  picks among them. It learns which paths work in each network (home Wi-Fi, each mobile operator) and closes
  connections that freeze.
- **Russian sites go direct.** Russian domains and addresses bypass the tunnel.
- **Profiles.** A profile is added from a link (`vdtun://add?u=https://…/vdtun.json`) and refreshed by itself
  (ETag). It is checked against the Ed25519 public key in `app/mobile/tactics.pub` and
  `app/cmd/*/tactics.pub`, so to use your own servers, replace that key with yours.
- **Direct paths, automatically.** In each network the app checks whether the direct path to the exit works
  and uses it where it does; where it freezes or breaks, traffic goes through the entry server. A switch turns
  direct paths off entirely (Advanced → Speed boost). The window only says that the speed boost is on.
- **Reserve path and channel boost (0.4.0).** The reserve path looks like a video call over TURN/TLS. The boost starts
  in the background while the ordinary VPN already works: the exit server connects to the device, or the device
  opens a "call" over UDP (STUN checks, RTP-looking packets, QUIC inside) with keys received through the VPN. New
  connections then go straight to the exit; when the boost stops, they go through the entry server again. The server
  side is not in this repository. On macOS the
  boost is the "call" only; on Windows neither the call nor the boost is used yet, as they have not been tried
  on a real computer. Not tested inside Russia yet.
- **Second reserve path: storage sync (0.4.5).** From outside it is the sync client of a cloud storage service: one
  TLS connection with a short single-packet hello, HTTP/2, data in upload (PUT) and long-poll download (GET) requests
  of a few megabytes, an HMAC token in each request; smux inside carries the device's connections. The site on the
  same name is an ordinary storage login page to anybody else. Every user has a key of their own, made from a master
  key and the user's name, so one user can be switched off without touching the others. Since 0.4.6 it is
  the second path in line: it joins a connection's race as soon as the first wave of ordinary paths has failed, is
  checked at the start, in a new network and then once an hour, and hangs up after 90 seconds without connections. smux
  version 2 gives every connection its own window, so one slow download no longer holds the others. Since 0.4.8
  a connection that has died silently is replaced within seconds, parts follow each other without pauses, and small
  pieces carry random padding. It also runs on
  Windows (a plain TLS connection, no socket tricks), though not tried on a real PC yet. The client side is `app/sklad`;
  the server side is not in this repository.
- **Sites through the tunnel.** Russian traffic goes direct, except for chosen sites that must go through
  the tunnel. Their list comes in the signed profile (`vpn_domains`), so it changes without a new app version.
- **Settings from the profile.** The resolver asked through the tunnel (`dns`), the Russian zones and the
  resolver for Russian names, the GeoIP rule set and the check URLs come in the signed profile too; without them
  the app uses its built-in defaults. A UDP path (Hysteria2 with port hopping) is one more variant in the race.
- **Anonymous summary, always on since 0.4.4.** About every 10 minutes the app sends the profile's server how many
  path checks passed, how long they took and how often connections froze, per kind of network (mobile operator code,
  Wi-Fi, desktop). No addresses, sites, network names or profile token (`app/internal/app/report.go`).
- **Android:** a VpnService with a round connect button and traffic (speed and totals for the session).
- **Desktop:** a tray app with three modes: system proxy, whole computer (TUN), or configured apps only
  (SOCKS5/HTTP on 127.0.0.1:1080).
  On macOS whole-computer mode uses a small root helper (`--tun-helper`, a LaunchDaemon) installed once
  after the administrator password; the app itself never runs as root.
- **Updates.** Each platform updates itself from the profile's server: a manifest signed with the profile key
  (version, size and SHA-256 of every package) is fetched over the same pinned connection, and a package is
  installed only if the signature, version and hash match (`app/internal/update`).

## Layout

| Path | What |
|---|---|
| `app/internal/app` | controller: profile, path selection, probes, status page |
| `app/internal/selector` | which path to use, learned per network |
| `app/internal/front` | local SOCKS5 + HTTP proxy, racing paths, freeze detection |
| `app/internal/mobiletun` | Android network stack on the TUN descriptor (gVisor), DNS, traffic counters |
| `app/internal/bundle`, `profile` | signed profiles, profile links |
| `app/internal/update`, `version` | self-update: signed manifest, verified download; the app version |
| `app/internal/tunhelper` | macOS root helper for whole-computer mode (Unix socket, one user) |
| `app/vdcall` | client side of the call reserve path and of the boost |
| `app/sklad` | client side of the storage-sync reserve path (tokens, part streams, smux) |
| `app/mobile` | Go library for Android (gomobile) |
| `app/cmd/tunnelgui` | desktop app with tray and window |
| `app/cmd/tunnelapp` | headless controller |
| `android/` | Android app (Java, no extra libraries) |
| `tools/` | build scripts for the cores and the APK |

## Build

Needs Go 1.27.5+.

```bash
cd app && go test ./...
```

Cores (xray, sing-box) are built from source with vulnerable libraries bumped:

```bash
TARGETS="darwin/arm64 windows/amd64" tools/build-cores.sh   # -> out/cores/<os>-<arch>/
```

Android APK (also needs gomobile, JDK 17+, Android SDK and NDK):

```bash
go install golang.org/x/mobile/cmd/gomobile@latest
tools/build-android.sh   # -> android/app/build/outputs/apk/release/
```

To sign a release, put `out/android/release.properties` (`storeFile`, `storePassword`, `keyAlias`,
`keyPassword`) next to the repository. It is never committed. Without it the release APK is unsigned.

See `app/SECURITY.md` for the security review notes (in Russian).

## Author and license

Developed by **Daniil Vaverniak** ([DV-Design](https://github.com/DV-Design)).
Released under the [MIT License](LICENSE).

The cores are separate projects under their own licenses: sing-box (GPL-3.0) and Xray-core (MPL-2.0).
They are built from source by `tools/build-cores.sh` and are not part of this repository.
