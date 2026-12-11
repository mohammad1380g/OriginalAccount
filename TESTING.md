# Validation scope

The GUI and configuration wrapper are new software. The packaged sing-box 1.14.9 core is unmodified.

Completed checks:

- 46 automated core checks, including import parsing, unsupported option rejection, credential redaction, CSV escaping, RDP exclusions, LAN restrictions, absence of direct fallback and pre-connection probe success/failure/cancellation.
- Official sing-box check accepted seven generated configurations: HTTP system/local, HTTPS, SOCKS5, WireGuard, OpenVPN and authenticated LAN.
- A real local-only HTTP CONNECT integration verified authentication and a response passed through the official core. It did not use an external proxy or modify host routes, DNS, firewall or system-proxy settings.
- 25 mocked network lifecycle checks exercise arm, reconnect, drift detection, unmanaged policy refusal, unsupported IPv6 scopes, failed rule creation and idempotent recovery.
- Release CI validates the generated rules through the real Windows Server 2022 NetSecurity provider. It creates only uniquely named disabled rules, removes those exact rules, and checks that firewall profile settings are unchanged. This validates rule syntax; it does not prove end-to-end packet enforcement.
- WPF application compiled and visually inspected. Production executable requests requireAdministrator. GUI-only preview uses a separate build manifest and is not included in the release.

Not completed:

- Live Windows Server 2022 TUN / Windows Firewall end-to-end testing.
- Actual provider-specific HTTP, WireGuard and OpenVPN authentication.
- Packet-capture DNS/IP leak verification and fresh RDP reconnection on the destination server.
- Sleep, reboot, interface churn and concurrent organizational policy update tests.

Network lifecycle tests mock all network cmdlets and the privilege check. The separate opt-in Windows compatibility check uses real disabled rules on the disposable CI runner. Neither check establishes live Windows Filtering Platform enforcement. Do not equate test success with a verified leak-free deployment.

Run the C# tests with the path to the official engine and a scratch output directory. Run Sepehr.Tests/Network.Tests.ps1 with a scratch WorkDirectory. No real credentials are required.
