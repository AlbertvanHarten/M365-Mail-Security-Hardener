# M365 Mail Security Hardener

A PowerShell tool for auditing and hardening Microsoft 365 inbound email security for a custom domain.

The tool guides an administrator through Microsoft 365 DNSSEC-capable MX configuration, inbound SMTP DANE, domain DNSSEC checks, and DKIM configuration with 2048-bit keys.

## What it does

- Detects the authoritative DNS provider from the domain's nameservers.
- Connects to Exchange Online.
- Confirms that the supplied domain exists in the Microsoft 365 tenant.
- Enables the Microsoft DNSSEC-capable MX endpoint.
- Shows the MX record that must be published and waits until it resolves publicly.
- Checks whether the domain is DNSSEC-signed.
- Checks whether a parent-zone DS record is present.
- Checks and enables inbound SMTP DANE.
- Verifies the Microsoft TLSA record.
- Creates a DKIM signing configuration when one does not already exist.
- Shows the required `selector1` and `selector2` DKIM CNAME records.
- Waits until the DKIM CNAME records resolve correctly.
- Enables DKIM signing.
- Rotates DKIM keys to 2048 bit when required.

## What it does not do

The script does **not** automatically edit DNS records at your DNS provider. When an MX or DKIM CNAME change is required, it displays the exact record and waits for you to create it.

It also does not configure SPF or DMARC records.

## Requirements

- PowerShell
- The `dig` DNS command-line utility available in `PATH`
- Internet access
- A Microsoft 365 tenant with the target domain configured as an accepted domain
- Sufficient Exchange Online administrative permissions
- Permission to change the domain's authoritative DNS records

The script installs the `ExchangeOnlineManagement` PowerShell module for the current user if it is not already installed.

## Usage

Open PowerShell and run:

```powershell
./M365-Mail-Security-Hardener.ps1
```

Enter the custom domain when prompted.

The script connects interactively to Exchange Online and then performs the checks and configuration steps. If a DNS change is necessary, it pauses and waits for you to publish the requested record before continuing.

## Important

This tool can make changes to Microsoft 365 mail-security configuration. Review the source code before use and test changes appropriately for your environment.

DNS propagation and Microsoft 365 service propagation can take time. The script intentionally waits and retries where the required DNS or Microsoft-side configuration has not yet become visible.

## Security scope

This project is intended as an email-security hardening and validation tool. Its focus is:

- DNSSEC for the mail domain
- Microsoft 365 DNSSEC-capable MX configuration
- SMTP DANE/TLSA
- DKIM signing
- 2048-bit DKIM keys

## Author

Developed by **Albert van Harten / Computernørden ApS**.

## License

Released under the MIT License. See [LICENSE](LICENSE).
