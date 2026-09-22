<#
.SYNOPSIS
    Audits and hardens Microsoft 365 inbound mail security for a custom domain.

.DESCRIPTION
    M365 Mail Security Hardener assists an administrator with enabling and
    validating Microsoft 365 mail security features for a custom domain.

    The script:
      - Detects the authoritative DNS provider from nameservers.
      - Connects to Exchange Online and verifies the domain exists in the tenant.
      - Enables the Microsoft DNSSEC-capable MX endpoint and waits for DNS publication.
      - Checks whether the domain itself is DNSSEC-signed and whether a DS record exists.
      - Enables and validates inbound SMTP DANE/TLSA.
      - Creates DKIM signing configuration when required.
      - Displays the required DKIM CNAME records and waits for them to resolve.
      - Enables DKIM signing.
      - Rotates DKIM keys to 2048 bit when required.

    DNS records that must be created at the authoritative DNS provider are shown
    to the administrator and are not modified automatically by this script.

.NOTES
    Author: Albert van Harten / Computernørden ApS
    License: MIT
    Repository-ready release: 2026

    This tool makes configuration changes in Microsoft 365. Review the script
    and understand the changes before running it in a production tenant.
#>

Clear-Host

$domain = (Read-Host "Domain").Trim().TrimEnd(".")

if (-not $domain) {
    Write-Host "ERROR: No domain entered."
    exit
}

if (-not (Get-Command dig -ErrorAction SilentlyContinue)) {
    Write-Host "ERROR: dig is not installed."
    exit
}

# ------------------------------------------------------------
# DNS provider
# ------------------------------------------------------------

$nameservers = @(dig NS $domain +short | Where-Object { $_ })
$ns = $nameservers | Select-Object -First 1

if (-not $ns) {
    Write-Host "ERROR: No authoritative nameserver found."
    exit
}

$provider = "Unknown"
$login = ""

if ($ns -like "*.computernoerderne.dk.") {
    $provider = "Computernorden / cPanel"
}
elseif ($ns -like "*.cloudflare.com.") {
    $provider = "Cloudflare"
    $login = "https://dash.cloudflare.com/"
}
elseif ($ns -like "*.one.com.") {
    $provider = "one.com"
    $login = "https://www.one.com/admin/"
}
elseif ($ns -like "*.simply.com.") {
    $provider = "Simply.com"
    $login = "https://www.simply.com/dk/controlpanel/"
}
elseif ($ns -like "*.domaincontrol.com.") {
    $provider = "GoDaddy"
    $login = "https://account.godaddy.com/"
}
elseif ($ns -like "*.azure-dns.*") {
    $provider = "Microsoft Azure DNS"
    $login = "https://portal.azure.com/"
}

Write-Host ""
Write-Host "DNS: $($nameservers -join ', ')"
Write-Host "Provider: $provider"

if ($login) {
    Write-Host "Login: $login"
}

# ------------------------------------------------------------
# Exchange Online
# ------------------------------------------------------------

if (-not (Get-Module -ListAvailable ExchangeOnlineManagement)) {
    Install-Module ExchangeOnlineManagement -Scope CurrentUser -Force | Out-Null
}

Import-Module ExchangeOnlineManagement | Out-Null
Connect-ExchangeOnline -ShowBanner:$false | Out-Null

if (-not (Get-AcceptedDomain -Identity $domain -ErrorAction SilentlyContinue)) {
    Write-Host ""
    Write-Host "ERROR: $domain is not present in this Microsoft 365 tenant."
    exit
}

# ------------------------------------------------------------
# Microsoft DNSSEC MX
# ------------------------------------------------------------

$currentMx = @(dig MX $domain +short)

Write-Host ""
Write-Host "Current MX:"
$currentMx | ForEach-Object { Write-Host $_ }

try {
    $result = Enable-DnssecForVerifiedDomain -DomainName $domain -ErrorAction Stop
}
catch {
    Write-Host ""
    Write-Host "ERROR enabling Microsoft DNSSEC:"
    Write-Host $_.Exception.Message
    exit
}

$mx = $result.DnssecMxValue

if (-not $mx) {
    $mx = $result.MxValue
}

if (-not $mx) {
    Write-Host ""
    Write-Host "ERROR: Microsoft did not return an MX value."
    exit
}

$mx = $mx.Trim().TrimEnd(".")

$existingMicrosoftMx = $currentMx | Where-Object {
    $_ -match [regex]::Escape($mx)
}

if ($existingMicrosoftMx) {
    Write-Host ""
    Write-Host "Microsoft DNSSEC MX: ALREADY ACTIVE"
}
else {
    Write-Host ""
    Write-Host "ADD THIS MX RECORD:"
    Write-Host ""
    Write-Host "Type:     MX"
    Write-Host "Host:     @"
    Write-Host "Target:   $mx"
    Write-Host "Priority: 20"
    Write-Host ""

    Read-Host "Press ENTER when the MX record has been added"

    Write-Host ""
    Write-Host "Waiting for MX..."

    do {
        $publicMx = @(dig MX $domain +short)

        $found = $publicMx | Where-Object {
            $_ -match [regex]::Escape($mx)
        }

        if (-not $found) {
            Start-Sleep -Seconds 10
        }

    } until ($found)

    Write-Host "MX found in DNS."
}

# ------------------------------------------------------------
# Domain DNSSEC
# ------------------------------------------------------------

Write-Host ""

$dnskeys = @(dig DNSKEY $domain "@$ns" +short | Where-Object { $_ })

if ($dnskeys.Count -eq 0) {
    Write-Host "Domain DNSSEC: NOT ENABLED"

    if ($provider -eq "Computernorden / cPanel") {
        Write-Host "Enable DNSSEC for $domain in cPanel/WHM."
    }
    elseif ($login) {
        Write-Host "Enable DNSSEC at $provider"
        Write-Host "Login: $login"
    }
    else {
        Write-Host "Enable DNSSEC at the authoritative DNS provider."
    }
}
else {
    Write-Host "Domain DNSSEC: ENABLED"

    $ds = @(dig DS $domain +short | Where-Object { $_ })

    if ($ds.Count -eq 0) {
        Write-Host "DS record: MISSING"
    }
    else {
        Write-Host "DS record: OK"
    }
}

# ------------------------------------------------------------
# DANE
# ------------------------------------------------------------

Write-Host ""
Write-Host "Checking DANE..."

$tlsaName = "_25._tcp.$mx"
$tlsa = @(dig TLSA $tlsaName +short | Where-Object { $_ })

if ($tlsa.Count -gt 0) {
    Write-Host "DANE: ENABLED"
    Write-Host "TLSA record: OK"
}
else {
    Write-Host "DANE: NOT ACTIVE"
    Write-Host "Enabling DANE..."

    try {
        Enable-SmtpDaneInbound `
            -DomainName $domain `
            -ErrorAction Stop | Out-Null
    }
    catch {
        Write-Host "ERROR enabling DANE:"
        Write-Host $_.Exception.Message
        exit
    }

    Write-Host "Waiting for Microsoft TLSA record..."

    do {
        $tlsa = @(dig TLSA $tlsaName +short | Where-Object { $_ })

        if ($tlsa.Count -eq 0) {
            Start-Sleep -Seconds 30
        }

    } until ($tlsa.Count -gt 0)

    Write-Host "DANE: ENABLED"
    Write-Host "TLSA record: OK"
}

# ------------------------------------------------------------
# DKIM
# ------------------------------------------------------------

Write-Host ""
Write-Host "Checking DKIM..."

$dkim = Get-DkimSigningConfig -ErrorAction SilentlyContinue |
    Where-Object { $_.Domain -eq $domain -or $_.Name -eq $domain }

if (-not $dkim) {
    Write-Host "DKIM: NOT CONFIGURED"
    Write-Host "Creating DKIM configuration..."

    try {
        New-DkimSigningConfig `
            -DomainName $domain `
            -Enabled $false `
            -KeySize 2048 `
            -ErrorAction Stop | Out-Null
    }
    catch {
        Write-Host "ERROR creating DKIM:"
        Write-Host $_.Exception.Message
        exit
    }

    Start-Sleep -Seconds 2

    $dkim = Get-DkimSigningConfig -ErrorAction SilentlyContinue |
        Where-Object { $_.Domain -eq $domain -or $_.Name -eq $domain }
}

if (-not $dkim) {
    Write-Host "ERROR: Microsoft still did not return a DKIM configuration."
    exit
}

$selector1 = $dkim.Selector1CNAME
$selector2 = $dkim.Selector2CNAME

if (-not $selector1 -or -not $selector2) {
    Write-Host "ERROR: Microsoft did not return DKIM selector CNAME values."
    exit
}

$selector1 = $selector1.TrimEnd(".")
$selector2 = $selector2.TrimEnd(".")

# ------------------------------------------------------------
# Check DKIM CNAMEs
# ------------------------------------------------------------

$cname1 = dig CNAME "selector1._domainkey.$domain" +short |
    Select-Object -First 1

$cname2 = dig CNAME "selector2._domainkey.$domain" +short |
    Select-Object -First 1

if ($cname1) {
    $cname1 = $cname1.Trim().TrimEnd(".")
}

if ($cname2) {
    $cname2 = $cname2.Trim().TrimEnd(".")
}

$cnameCorrect = (
    ($cname1 -eq $selector1) -and
    ($cname2 -eq $selector2)
)

if (-not $cnameCorrect) {
    Write-Host ""
    Write-Host "ADD THESE CNAME RECORDS:"
    Write-Host ""
    Write-Host "Type:   CNAME"
    Write-Host "Host:   selector1._domainkey"
    Write-Host "Target: $selector1"
    Write-Host ""
    Write-Host "Type:   CNAME"
    Write-Host "Host:   selector2._domainkey"
    Write-Host "Target: $selector2"
    Write-Host ""

    Read-Host "Press ENTER when the CNAME records have been added"

    Write-Host ""
    Write-Host "Waiting for DKIM DNS..."

    do {
        $cname1 = dig CNAME "selector1._domainkey.$domain" +short |
            Select-Object -First 1

        $cname2 = dig CNAME "selector2._domainkey.$domain" +short |
            Select-Object -First 1

        if ($cname1) {
            $cname1 = $cname1.Trim().TrimEnd(".")
        }

        if ($cname2) {
            $cname2 = $cname2.Trim().TrimEnd(".")
        }

        $cnameCorrect = (
            ($cname1 -eq $selector1) -and
            ($cname2 -eq $selector2)
        )

        if (-not $cnameCorrect) {
            Start-Sleep -Seconds 10
        }

    } until ($cnameCorrect)

    Write-Host "DKIM CNAME records: OK"
}
else {
    Write-Host "DKIM CNAME records: OK"
}

# ------------------------------------------------------------
# Enable DKIM
# ------------------------------------------------------------

$dkim = Get-DkimSigningConfig -ErrorAction SilentlyContinue |
    Where-Object { $_.Domain -eq $domain -or $_.Name -eq $domain }

if (-not $dkim.Enabled) {
    Write-Host "DKIM: NOT ENABLED"
    Write-Host "Waiting for Microsoft to recognise the CNAME records..."

    $dkimEnabled = $false

    do {
        try {
            Set-DkimSigningConfig `
                -Identity $domain `
                -Enabled $true `
                -ErrorAction Stop | Out-Null

            $dkimEnabled = $true
        }
        catch {
            if ($_.Exception.Message -match "CNAME record does not exist") {
                Write-Host "Microsoft has not detected them yet. Retrying in 30 seconds..."
                Start-Sleep -Seconds 30
            }
            else {
                Write-Host "ERROR enabling DKIM:"
                Write-Host $_.Exception.Message
                exit
            }
        }

    } until ($dkimEnabled)
}

Write-Host "DKIM: ENABLED"

# ------------------------------------------------------------
# Rotate DKIM to 2048 bit
# ------------------------------------------------------------

$dkim = Get-DkimSigningConfig -ErrorAction SilentlyContinue |
    Where-Object { $_.Domain -eq $domain -or $_.Name -eq $domain }

Write-Host ""
Write-Host "DKIM key size:"
Write-Host "Selector 1: $($dkim.Selector1KeySize) bit"
Write-Host "Selector 2: $($dkim.Selector2KeySize) bit"

if (
    ($dkim.Selector1KeySize -ne 2048) -or
    ($dkim.Selector2KeySize -ne 2048)
) {
    Write-Host ""
    Write-Host "Upgrading DKIM keys to 2048 bit..."

    try {
        Rotate-DkimSigningConfig `
            -Identity $domain `
            -KeySize 2048 `
            -Confirm:$false `
            -ErrorAction Stop | Out-Null
    }
    catch {
        Write-Host "ERROR rotating DKIM:"
        Write-Host $_.Exception.Message
        exit
    }

    Start-Sleep -Seconds 5

    $dkim = Get-DkimSigningConfig -ErrorAction SilentlyContinue |
        Where-Object { $_.Domain -eq $domain -or $_.Name -eq $domain }

    if (
        ($dkim.Selector1KeySize -ne 2048) -or
        ($dkim.Selector2KeySize -ne 2048)
    ) {
        try {
            Rotate-DkimSigningConfig `
                -Identity $domain `
                -KeySize 2048 `
                -Confirm:$false `
                -ErrorAction Stop | Out-Null
        }
        catch {
            Write-Host "ERROR rotating second DKIM selector:"
            Write-Host $_.Exception.Message
            exit
        }

        Start-Sleep -Seconds 5
    }
}

$dkim = Get-DkimSigningConfig -ErrorAction SilentlyContinue |
    Where-Object { $_.Domain -eq $domain -or $_.Name -eq $domain }

Write-Host ""
Write-Host "DKIM final status:"
Write-Host "Enabled:    $($dkim.Enabled)"
Write-Host "Selector 1: $($dkim.Selector1KeySize) bit"
Write-Host "Selector 2: $($dkim.Selector2KeySize) bit"

Write-Host ""
Write-Host "Finished."