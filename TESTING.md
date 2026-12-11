# Validation scope

The GUI and configuration wrapper are new software. The packaged sing-box 1.14.9 core is unmodified.

Completed checks:

- 38 automated core checks, including import parsing, unsupported option rejection, credential redaction, CSV escaping, RDP exclusions, LAN restrictions and absence of direct fallback.
- Official sing-box check accepted seven generated configurations: HTTP system/local, HTTPS, SOCKS5, WireGuard, OpenVPN and authenticated LAN.
- A real local-only HTTP CONNECT integration verified authentication and a response passed through the official core. It did not use an external proxy or modify host routes, DNS, firewall or system-proxy settings.
- 20 mocked network lifecycle checks exercised arm, reconnect, drift detection, unmanaged policy refusal and idempotent recovery.
- WPF application compiled and visually inspected. Production executable requests requireAdministrator. GUI-only preview uses a separate build manifest and is not included in the release.

Not completed:

- Live Windows Server 2022 TUN / Windows Firewall end-to-end testing.
- Actual provider-specific HTTP, WireGuard and OpenVPN authentication.
- Packet-capture DNS/IP leak verification and fresh RDP reconnection on the destination server.
- Sleep, reboot, interface churn and concurrent organizational policy update tests.

Network tests mock all network cmdlets and the privilege check. They establish transaction and policy intent, not Windows Filtering Platform enforcement. Do not equate simulation success with a verified leak-free deployment.

Run the C# tests with the path to the official engine and a scratch output directory. Run Sepehr.Tests/Network.Tests.ps1 with a scratch WorkDirectory. No real credentials are required.
