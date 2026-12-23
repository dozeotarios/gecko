# Gecko

Gecko is an open-source iOS identity and network toolkit built on the working
LARA v0.1 kernel-exploit base. It is a **new project name and UI**, not the
closed-source Kameleon app.

## Features

- DarkSword kernel read/write with LARA's local kernelcache/XPF offset finder
- real RemoteCall / TaskRop stack
- **Profiles** for identity save, switch and nuke:
  - Hinge, Tinder, Snapchat, Instagram, OKCupid, Reddit
  - Badoo, Feeld, TikTok, Threads, Vinted, Meta
  - keychain, container, AppGroup, TCC, cookies, MobileGestalt and IDFV handling
- **Containers** — Kameleon-style cross-app identity groups. A named container maps one saved profile per selected app; you can keep several containers for the same app and switch the whole group. Switching restores each app's saved state and checkpoints the active state first.
- **Network** tools:
  - public IP intelligence (country, city, ISP, ASN)
  - identity-country coherence check
  - DNS leak test via `bash.ws`
  - proxy rotation with egress verification
  - optional IPQS fraud-score / proxy / VPN / Tor lookup using your own API key
- **Location**: GPS spoofing through CoreLocation's `CLSimulationManager`
- **Device API**: Kameleon-style HTTP API on port 8080 (`/ping`, `/status`, `/spoof`, containers, GPS, `/ipintel`, `/ipintel/dns`, `/rotate/*`) with an in-app API-docs screen
- **LARA-style remote API** on port **8765** ([HTTP_ENDPOINT.md](HTTP_ENDPOINT.md)) (`X-Gecko-Token`, from the newer Spoof LARA source): status/logs, one-tap camera control, dynamic JavaScriptCore kernel modules, settings, files, VFS and Keychain explorer, plus remote nuke/respring actions
- **Deeper identity reset** from the newer LARA engine: installed-app discovery/custom targets, APN token capture/sweep/restore, TCC dump/probe, install fingerprints (birth times and `iTunesMetadata`), Safari/system containers, TCC cleanup and parallel verified resets
- **TCC & APN tools** in the Tools tab: Dump APN, Dump Keychain, Probe TCC Read Access, Dump TCC Database and Purge APN
- **Camera/kernel research upgrades**: one-tap frame capture, camring/proc-walk research modules and updated DarkSword/RemoteCall/VFS/IOReg code

- File manager, MobileGestalt editor, font/tweak tools, JIT, OTA helpers and the
  rest of the LARA engine
- full-screen **Gecko** dashboard with engine status, quick actions and system
  readiness

## Build

Requirements: macOS, Xcode, and `ldid` (`brew install ldid`).

```sh
cd Gecko
chmod +x scripts/build_ipa.sh
./scripts/build_ipa.sh
```

The script builds `Gecko.xcodeproj` for arm64e, saves the Xcode log to
`build/xcodebuild.log`, signs with `Config/Gecko.entitlements` using `ldid`,
and writes `build/Gecko.ipa`.

The GitHub Actions workflow (`.github/workflows/build.yml`) can also build it
on macOS.

The private entitlements are required; ordinary free provisioning will not be
enough. Set your own development team if building from Xcode.

## First run

1. Install and launch Gecko.
2. Tap **Run exploit** on the home screen.
3. Let Gecko download a matching kernelcache, or import one in Settings.
4. Open **Profiles** to save/switch/nuke app identities.
5. Network tools and GPS are available from the home screen.
6. For cross-app containers: save one or more profiles per app first, open
   **Containers → New Container**, pick one profile per app (or tap **Use
   Currently Active Profiles**) and name the group. **Switch** restores all
   apps in that group; create another container to keep a second group for the
   same app.

Upstream LARA's supported range is iOS 17.1–18.7.1 and iOS 26.0–26.0.1, with
M5/A19 excluded. Older 16.x versions are untested.

## What changed from LARA

The project, target, product, scheme, source folder, app display name, bundle
ID, logging/queue names, source files and UI were renamed to Gecko. The app
icon and dashboard were redesigned. The identity target roster, network tools,
GPS bridge and Kameleon-derived helpers were added.

See `docs/PROVENANCE.md` for the upstream commits and `NOTICE.md` for third-party
attribution.

## Status

The Swift and plist changes have been syntax-checked and the bundle/entitlement
files validate. The project has **not been compiled or device-tested** in this
Windows environment.

Known caveats:

- LARA's DarkSword engine still has its upstream reliability issues.
- GPS relies on the private `CLSimulationManager` and the added
  `com.apple.locationd.simulation` entitlement; test it on your device.
- App-specific handlers use LARA's generic ProfileEngine plus Kameleon
  keywords/groups. Badoo/TikTok may need extra fixes.
- Kameleon's DRM, App Attest/DeviceCheck session, diagnostics and server-only
  data are not included.

## Licence

Gecko is a modified work based on LARA (AGPL-3.0) and is distributed under
AGPL-3.0. `LICENSE` is included. Third-party notices and licence copies are in
`NOTICE.md`. If you distribute a binary, publish the corresponding source.
