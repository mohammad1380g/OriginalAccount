# Validation scope

The GUI and configuration wrapper are new software. The packaged sing-box 1.14.9 core is unmodified.

Completed checks:

- 118 automated core checks, including import parsing, unsupported option rejection, credential redaction, CSV escaping, RDP exclusions, LAN restrictions, absence of direct fallback and pre-connection probe success/failure/cancellation. Editor tests cover independent copies, invalid edits, credentials, HTTPS certificate identity, WireGuard keys, and multi-server OpenVPN transport/CA preservation. Local route selection and error classification are regression-tested.
- Official sing-box check accepted twelve generated configurations: HTTP system/local, HTTPS, SOCKS5, WireGuard, OpenVPN, authenticated LAN, selected-application routing, explicit direct UDP DNS, provider-decided HTTP/SOCKS DNS and proxied TCP DNS.
- A real local-only HTTP CONNECT integration verified authentication and a response passed through the official core when only the exact test executable was allowed and unmatched traffic was blocked. It also verified authenticated loopback statistics, upload/download totals after connection closure, no double-counting and preservation of the last totals on failure. It did not use an external proxy or modify host routes, DNS, firewall or system-proxy settings.
- A separate local-machine diagnostic successfully completed HTTPS and parsed an exit address through an existing authenticated HTTP provider with another VPN active. This used the same Engine.Test path and saved profile, without changing OS network settings. Credentials, provider identifiers and exit IP are not included in the repository. The updated diagnostic also detected an exit country and retained nonzero upload/download totals after stopping. This single check does not establish other providers or server deployment behavior.
- 29 mocked network lifecycle checks exercise arm, reconnect, drift detection, unmanaged policy refusal, unsupported IPv6 scopes, failed rule creation, idempotent recovery, core-only direct opt-in, DNS allowances and revoking opt-in rules on reconnect.
- The release workflow requires validation of both default (9 shapes) and opt-in direct/DNS (12 shapes) rules through the real Windows Server 2022 NetSecurity provider before publishing. It creates only uniquely named disabled rules, removes those exact rules, and checks that firewall profile settings are unchanged. The packaged network-tests.txt records that build's results. This validates rule syntax; it does not prove end-to-end packet enforcement.
- Seventeen WPF resource checks instantiate the actual windows without showing them or changing profiles/network settings. They verify logo and flag resource loading, protected defaults, preview restrictions, read-only settings, profile selection across refreshes, and clearing stale no-selection errors. The WPF application compiled; visual inspection of the redesigned 0.2.0 windows was interrupted and is not claimed complete. Production executable requests requireAdministrator. GUI-only preview uses a separate build manifest and is not included in the release.

Additional DNS validation:

- All 50 user-supplied catalog addresses are retained, including four explicitly marked private addresses; no live availability or physical US location is inferred from those labels.
- DNS wire parsing checks transaction IDs, response/question types, actual A records, REFUSED, truncated responses and compression-pointer loops. Real local UDP/TCP servers and cancellation are tested.
- The real core returns a synthetic local A mapping and restores its original domain before passing it to an HTTP CONNECT proxy. Explicit direct routes retain their selected resolver; unsupported WireGuard provider-DNS mode is rejected.
- A real-core resolver-test integration checks that a request for the selected IP on port 53 reaches that IP via the upstream proxy instead of being hijacked to the app's normal DNS. Missing proxy transport cannot fall back to direct.
- Two local-only diagnostics through the saved provider succeeded: HTTPS using provider-decided destination resolution, and a validated Cloudflare DoH response for example.com through the isolated DNS-test transport. No credentials or exit IPs are included here. The entire imported ISP list has not been live-tested.

Not completed:

- Live Windows Server 2022 TUN / Windows Firewall end-to-end testing.
- Broad provider coverage and actual WireGuard/OpenVPN authentication.
- Packet-capture DNS/IP leak verification and fresh RDP reconnection on the destination server.
- Sleep, reboot, interface churn and concurrent organizational policy update tests.

Network lifecycle tests mock all network cmdlets and the privilege check. The separate opt-in Windows compatibility check uses real disabled rules on the disposable CI runner. Neither check establishes live Windows Filtering Platform enforcement. Do not equate test success with a verified leak-free deployment.

Country tests distinguish Cloudflare loc from edge colo; invalid codes are rejected. DNS tests reject incompatible UDP-over-HTTP settings and validate explicit direct opt-in. Health checks use a separate authenticated inbound forced through the selected proxy even when normal routing defaults to direct.

Run the C# tests with the path to the official engine and a scratch output directory. Run Sepehr.Tests/Network.Tests.ps1 with a scratch WorkDirectory. No real credentials are required.
