# M365 Mail Security Hardener

**Version 2.3**

A PowerShell tool for auditing and interactively hardening Microsoft 365 email security for custom domains.

## Features

- Detects the authoritative DNS provider.
- Connects interactively to Exchange Online.
- Supports audit-only and interactive hardening modes.
- Enables Microsoft DNSSEC-capable MX endpoints.
- Provides exact DNS records and waits for publication.
- Validates DNSSEC using Cloudflare and Google public DNS resolvers.
- Bypasses local DNS caches by querying authoritative nameservers.
- Detects DNS propagation discrepancies.
- Enables inbound SMTP DANE.
- Verifies TLSA record publication.
- Creates and enables DKIM signing configurations.
- Supports DKIM key rotation to 2048 bits.
- Audits SPF enforcement and estimates DNS lookup usage.
- Audits DMARC enforcement and reporting configuration.
- Checks IPv6 record availability.
- Generates timestamped CSV audit reports.

## Requirements

- PowerShell (tested with Windows PowerShell 5.1).
- The `dig` DNS command-line utility available in PATH.
- Internet access.
- A Microsoft 365 tenant with the target domain configured.
- Sufficient Exchange Online administrative permissions.
- Permission to modify authoritative DNS records.

## Usage

### Audit-only mode

Performs an audit without modifying Exchange Online configuration.

```powershell
.\M365-Mail-Security-Hardener.ps1 -AuditOnly
```

### Interactive hardening mode

```powershell
.\M365-Mail-Security-Hardener.ps1
```

Enter the custom domain when prompted.

The script guides the administrator through the required Exchange Online and DNS configuration changes, waiting for DNS and Microsoft service propagation where necessary.

## DNS validation

Version 2.3 bypasses the local DNS resolver to avoid misleading results caused by stale DNS caches.

Authoritative nameservers provide the published DNS configuration. Cloudflare (1.1.1.1) and Google (8.8.8.8) provide recursive DNS and resolver-based DNSSEC validation.

The script does not require `delv`.

## What the script does not do

- Automatically modify DNS records at the DNS provider.
- Automatically modify SPF or DMARC records.
- Independently validate live SMTP certificate associations.
- Fully validate SPF evaluation for every possible sender.
- Perform complete IPv6 connectivity or RPKI validation.
- Change Microsoft-managed inbound SMTP cryptographic settings.

## Internet.nl results

Testing on a hardened Microsoft 365 domain achieved a score of 97% on the Internet.nl mail security test.

The remaining findings and recommendations concerned Microsoft-managed SMTP infrastructure:

- Insufficient TLS cipher suites.
- SHA-1 signatures during TLS key exchange.
- Missing post-quantum key exchange.
- TLS certificate key strength.

These settings cannot currently be changed through documented Exchange Online tenant configuration.

A score of 97% is an observed result, not a guaranteed maximum or minimum.

External validation is recommended:

- https://internet.nl/
- https://sikkerpånettet.dk/
- https://dmarcviewer.com/

## Important

This tool can modify production Microsoft 365 email-security configuration.

Review the source code before use. Verify that you are connected to the correct Microsoft 365 tenant and confirm successful email delivery before removing obsolete MX records.

DNS and Microsoft service propagation can take time.

The script focuses on email-domain security and does not constitute a complete Microsoft 365 tenant security audit.

## Version history

### 2.3

- Improved authoritative DNS discovery.
- Corrected PowerShell DNS argument handling.
- Added local DNS cache bypass.
- Added public resolver-based DNSSEC validation.
- Added DNS propagation detection.
- Added SPF and DMARC auditing.
- Added audit-only mode.
- Added CSV reporting.
- Removed delv dependency.
- Tested audit and interactive hardening modes under Windows PowerShell 5.1.

## Author

Developed by **Albert van Harten / Computernørden ApS**.

## License

Released under the MIT License. See [LICENSE](LICENSE).