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
    Version: 2.3 (2026)
    Optional tools: nmap, openssl. External Internet.nl testing is manual.

    This tool makes configuration changes in Microsoft 365. Review the script
    and understand the changes before running it in a production tenant.
#>

[CmdletBinding()]
param([switch]$AuditOnly, [string[]]$DnsResolvers = @('1.1.1.1','8.8.8.8'))
$ErrorActionPreference = 'Stop'
$script:results = New-Object System.Collections.ArrayList
function Report($Check, $Status, $Detail) {
    [void]$script:results.Add([pscustomobject]@{Check=$Check; Status=$Status; Detail=$Detail})
    Write-Host ("[{0}] {1}: {2}" -f $Status,$Check,$Detail)
}
function Invoke-DnsQuery($Server,$Name,$Type,[switch]$Authoritative) {
    $argsDns = @(("@{0}" -f $Server), ($Name.TrimEnd('.') + '.'), $Type, '+dnssec', '+time=5', '+tries=2', '+noall', '+comments', '+answer', '+noauthority', '+noadditional')
    if ($Authoritative) { $argsDns += '+norecurse' }
    $out = @(& dig @argsDns)
    if ($LASTEXITCODE -ne 0) { throw "DNS transport failure: $Server $Name $Type" }
    $header = $out -join "`n"
    if ($header -notmatch 'status: (NOERROR|NXDOMAIN),') { throw "DNS response failure: $Server $Name $Type" }
    if ($Authoritative -and $header -notmatch '(?m)^;; flags:[^;]*\baa\b') { throw "Non-authoritative response: $Server $Name $Type" }
    # Parse only the answer section; never treat referrals as answers.
    $inAnswer = $false
    $rows = @(foreach ($line in $out) {
        if ($line -match '^;; ANSWER SECTION:') { $inAnswer = $true; continue }
        if ($line -match '^;;') { $inAnswer = $false; continue }
        if ($inAnswer -and $line -match '^(\S+)\s+\d+\s+IN\s+(\S+)\s+(.+)$') {
            [pscustomobject]@{ Owner=$Matches[1].TrimEnd('.'); Type=$Matches[2]; Data=$Matches[3].Trim() }
        }
    })
    $owner = $Name.TrimEnd('.')
    $seen = @()
    do {
        if ($seen -contains $owner) { throw "DNS CNAME loop: $Name" }
        $seen += $owner
        $records = @($rows | Where-Object { $_.Owner -eq $owner -and $_.Type -eq $Type } | ForEach-Object { $_.Data })
        if ($records.Count -or $Type -eq 'CNAME' -or $Type -eq 'NS' -or $Authoritative) { break }
        $alias = @($rows | Where-Object { $_.Owner -eq $owner -and $_.Type -eq 'CNAME' })
        if ($alias.Count -ne 1) { break }
        $owner = $alias[0].Data.TrimEnd('.')
    } while ($true)
    [pscustomobject]@{ Records=$records; AD=($header -match '(?m)^;; flags:[^;]*\bad\b') }
}
function Public-Dns($Name,$Type) {
    foreach ($resolver in $DnsResolvers) {
        try { return (Invoke-DnsQuery $resolver $Name $Type).Records } catch { $lastError=$_.Exception.Message }
    }
    throw "No public resolver answered: $Name $Type ($lastError)"
}
function Query-Dns($Name,$Type) {
    # Use authoritative servers for customer-zone records, except parent-side DS.
    if ($script:authorityIPs -and $Type -ne 'DS' -and ($Name.TrimEnd('.') -eq $domain -or $Name.TrimEnd('.').EndsWith(".$domain",[StringComparison]::OrdinalIgnoreCase))) {
        $answers = @(); $failed = 0
        foreach ($ip in $script:authorityIPs) {
            try { $answers += Invoke-DnsQuery $ip $Name $Type -Authoritative } catch { $failed++ }
        }
        if (!$answers.Count) { throw "No authoritative answer: $Name $Type" }
        $actual = @($answers[0].Records)
        $key = (@($actual | Sort-Object -Unique) -join "`n")
        foreach ($answer in $answers) {
            if ((@($answer.Records | Sort-Object -Unique) -join "`n") -cne $key) { throw "Authoritative servers disagree: $Name $Type" }
        }
        if ($failed) { Write-Warning "Some authoritative endpoints did not answer: $Name $Type" }
        foreach ($resolver in $DnsResolvers) {
            try {
                $cached = Invoke-DnsQuery $resolver $Name $Type
                if ((@($cached.Records | Sort-Object -Unique) -join "`n") -cne $key) {
                    Report "DNS propagation $Name $Type ($resolver)" 'PROPAGATION PENDING' 'Recursive answer differs from authoritative DNS.'
                }
            } catch { Write-Warning "Public comparison unavailable: $resolver $Name $Type" }
        }
        return $actual
    }
    Public-Dns $Name $Type
}
function Test-ValidatedDns($Name,$Type,$Check) {
    $validated = @(); $issues = @()
    foreach ($resolver in $DnsResolvers) {
        try {
            $r = Invoke-DnsQuery $resolver $Name $Type
            if ($r.AD -and $r.Records.Count) { $validated += $resolver } else { $issues += "$resolver (no authenticated positive answer)" }
        } catch { $issues += "$resolver ($($_.Exception.Message))" }
    }
    if ($validated.Count -eq $DnsResolvers.Count) { Report $Check 'PASS' "Authenticated $Type answer from $($validated -join ', '); resolver-based validation." }
    else { Report $Check 'NOT VERIFIED' "Validated: $($validated -join ', '); unresolved: $($issues -join '; ')" }
}
function Wait-Dns([scriptblock]$Test,[int]$Seconds=900) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    do { if (& $Test) { return $true }; Start-Sleep 10 } while ((Get-Date) -lt $deadline)
    return $false
}
Clear-Host

$domain = (Read-Host "Domain").Trim().TrimEnd(".")

if ($domain -notmatch "^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$") {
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

$script:authorityIPs = @()
$nameservers = @(Public-Dns $domain NS)
if (!$nameservers.Count -or @($nameservers | Where-Object { $_ -match '\.root-servers\.net\.?$' }).Count) { throw "Invalid nameserver discovery for $domain" }
foreach ($server in $nameservers) {
    $script:authorityIPs += @(Public-Dns $server A)
}
$script:authorityIPs = @($script:authorityIPs | Sort-Object -Unique)
if (!$script:authorityIPs.Count) { throw 'No authoritative IPv4 nameserver addresses found.' }
# Confirm that the discovered servers actually serve the requested zone.
$confirmed = @()
foreach ($ip in $script:authorityIPs) {
    try {
        $soa = Invoke-DnsQuery $ip $domain SOA -Authoritative
        if ($soa.Records.Count -eq 1) { $confirmed += $ip }
    } catch { Write-Warning $_.Exception.Message }
}
$script:authorityIPs = @($confirmed)
if (!$script:authorityIPs.Count) { throw "No authoritative SOA confirmed for $domain; stopping before Exchange changes." }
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

if (-not $AuditOnly) {
try {
if ((Read-Host "Apply Exchange Online changes to $domain? Type YES") -cne 'YES') { throw 'Cancelled' }
# ------------------------------------------------------------
# Microsoft DNSSEC MX
# ------------------------------------------------------------

$currentMx = @(Query-Dns $domain MX)
$alreadyMx = @($currentMx | Where-Object { $_ -match "\.s-v1\.mx\.microsoft\.?$" })
if ($alreadyMx.Count -eq 1) {
    $result = [pscustomobject]@{DnssecMxValue=($alreadyMx[0] -split "\s+")[1]}
} else {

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
    throw "Hardening stopped; see preceding error."
}

}
$mx = $result.DnssecMxValue

if (-not $mx) {
    $mx = $result.MxValue
}

if (-not $mx) {
    Write-Host ""
    Write-Host "ERROR: Microsoft did not return an MX value."
    throw "Hardening stopped; see preceding error."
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

    $deadline = (Get-Date).AddMinutes(15)
    do {
        $publicMx = @(Query-Dns $domain MX)

        $found = $publicMx | Where-Object {
            $_ -match [regex]::Escape($mx)
        }

        if (-not $found) {
            Start-Sleep -Seconds 10
        }

    } until ($found -or (Get-Date) -ge $deadline)
    if (-not $found) { throw "MX publication timed out; rerun after propagation." }

    Write-Host "MX found in DNS."
    Write-Host "After confirming delivery, remove obsolete MX records at your DNS provider."
}

# ------------------------------------------------------------
# Domain DNSSEC
# ------------------------------------------------------------

Write-Host ""

$dnskeys = @(Query-Dns $domain DNSKEY | Where-Object { $_ })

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

    $ds = @(Query-Dns $domain DS | Where-Object { $_ })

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
$remainingMx = @(Query-Dns $domain MX)
if ($remainingMx.Count -ne 1 -or ($remainingMx[0] -split "\s+")[1].TrimEnd(".") -ne $mx) { throw "MX migration incomplete. Verify delivery and remove obsolete MX records, then rerun." }

$tlsaName = "_25._tcp.$mx"
$tlsa = @(Query-Dns $tlsaName TLSA | Where-Object { $_ })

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
        throw "Hardening stopped; see preceding error."
    }

    Write-Host "Waiting for Microsoft TLSA record..."

    $deadline = (Get-Date).AddMinutes(15)
    do {
        $tlsa = @(Query-Dns $tlsaName TLSA | Where-Object { $_ })

        if ($tlsa.Count -eq 0) {
            Start-Sleep -Seconds 30
        }

    } until ($tlsa.Count -gt 0 -or (Get-Date) -ge $deadline)
    if (-not $tlsa.Count) { throw "TLSA publication timed out." }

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
        throw "Hardening stopped; see preceding error."
    }

    Start-Sleep -Seconds 2

    $dkim = Get-DkimSigningConfig -ErrorAction SilentlyContinue |
        Where-Object { $_.Domain -eq $domain -or $_.Name -eq $domain }
}

if (-not $dkim) {
    Write-Host "ERROR: Microsoft still did not return a DKIM configuration."
    throw "Hardening stopped; see preceding error."
}

$selector1 = $dkim.Selector1CNAME
$selector2 = $dkim.Selector2CNAME

if (-not $selector1 -or -not $selector2) {
    Write-Host "ERROR: Microsoft did not return DKIM selector CNAME values."
    throw "Hardening stopped; see preceding error."
}

$selector1 = $selector1.TrimEnd(".")
$selector2 = $selector2.TrimEnd(".")

# ------------------------------------------------------------
# Check DKIM CNAMEs
# ------------------------------------------------------------

$cname1 = Query-Dns "selector1._domainkey.$domain" CNAME |
    Select-Object -First 1

$cname2 = Query-Dns "selector2._domainkey.$domain" CNAME |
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

    $deadline = (Get-Date).AddMinutes(15)
    do {
        $cname1 = Query-Dns "selector1._domainkey.$domain" CNAME |
            Select-Object -First 1

        $cname2 = Query-Dns "selector2._domainkey.$domain" CNAME |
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

    } until ($cnameCorrect -or (Get-Date) -ge $deadline)
    if (-not $cnameCorrect) { throw "DKIM CNAME publication timed out." }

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
    $deadline = (Get-Date).AddMinutes(20)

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
                throw "Hardening stopped; see preceding error."
            }
        }

    } until ($dkimEnabled -or (Get-Date) -ge $deadline)
    if (-not $dkimEnabled) { throw "DKIM activation timed out." }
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
        throw "Hardening stopped; see preceding error."
    }

    Write-Host "Rotation requested. Microsoft may require a waiting period before rotating the other selector."
}

$dkim = Get-DkimSigningConfig -ErrorAction SilentlyContinue |
    Where-Object { $_.Domain -eq $domain -or $_.Name -eq $domain }

Write-Host ""
Write-Host "DKIM final status:"
Write-Host "Enabled:    $($dkim.Enabled)"
Write-Host "Selector 1: $($dkim.Selector1KeySize) bit"
Write-Host "Selector 2: $($dkim.Selector2KeySize) bit"

Write-Host ""
Write-Host "Exchange configuration phase finished."
 } catch { Report 'Exchange hardening' 'FAIL' $_.Exception.Message }
} # hardening mode

# Independent post-configuration audit (also available with -AuditOnly).
function Audit($Name,[scriptblock]$Action) {
    try { & $Action } catch { Report $Name 'NOT VERIFIED' $_.Exception.Message }
}
function Txt($Name) {
    Query-Dns $Name TXT | ForEach-Object { ($_ -replace '"\s+"','').Trim('"') }
}
Audit 'DMARC' {
    $records = @(Txt "_dmarc.$domain" | Where-Object { $_ -match '^v=DMARC1\s*(;|$)' })
    if ($records.Count -ne 1) { Report 'DMARC' 'FAIL' 'Expected exactly one DMARC record; review DNS manually.'; return }
    $tags = @{}; foreach ($part in ($records[0] -split ';')) {
        if ($part -match '^\s*([^=]+)=(.*)$') { $key=$Matches[1].Trim(); if ($tags.ContainsKey($key)) { throw "Duplicate DMARC tag: $key" }; $tags[$key]=$Matches[2].Trim() }
    }
    if ($tags.p -eq 'reject' -and (!$tags.ContainsKey('pct') -or $tags.pct -eq '100') -and (!$tags.ContainsKey('sp') -or $tags.sp -eq 'reject')) { Report 'DMARC enforcement' 'PASS' 'Full reject policy published.' }
    else {
        Report 'DMARC enforcement' 'FAIL' 'Full reject enforcement not established.'
        $proposal = $records[0] -replace '(?i)(;\s*p\s*=)[^;]*','${1}reject' -replace '(?i)(;\s*pct\s*=)[^;]*','${1}100' -replace '(?i)(;\s*sp\s*=)[^;]*','${1}reject'
        if (!$tags.ContainsKey('p')) { $proposal += '; p=reject' }
        Write-Host "Proposed TXT (only after validating legitimate senders): $proposal"
    }
    if (!$tags.rua) { Report 'DMARC reporting' 'WARNING' 'No aggregate reporting destination.' } else { Report 'DMARC reporting' 'NOT VERIFIED' 'rua present; delivery and external authorization not tested.' }
}
function Count-Spf($Name,$Stack) {
    if ($Stack -contains $Name) { throw "SPF recursion cycle: $Name" }
    if ($Stack.Count -gt 10) { throw 'SPF recursion depth exceeded' }
    $r = @(Txt $Name | Where-Object { $_ -match '^v=spf1(?:\s|$)' })
    if ($r.Count -ne 1) { throw "Expected one SPF record at $Name" }
    $count=0
    foreach ($term in (($r[0] -split '\s+') | Select-Object -Skip 1)) {
        if ($term -match '%\{') { throw 'SPF macro requires sender-specific evaluation' }
        if ($term -match '^[+?~-]?all$') { break }
        if ($term -match '^(?:[+?~-])?(include:|redirect=)(.+)$') { $target=$Matches[2]; $count += 1 + (Count-Spf $target (@($Stack)+$Name)) }
        elseif ($term -match '^[+?~-]?(a|mx|ptr|exists)(:|/|$)') { $count++ }
        elseif ($term -notmatch '^[+?~-]?ip[46]:' -and $term -notmatch '^[^=]+=') { throw "Unrecognized SPF mechanism: $term" }
        if ($count -gt 10) { return $count }
    }
    return $count
}
Audit 'SPF' {
    $r=@(Txt $domain | Where-Object { $_ -match '^v=spf1(?:\s|$)' })
    if ($r.Count -ne 1) { Report 'SPF' 'FAIL' 'Expected exactly one SPF record.'; return }
    Write-Host "Existing SPF: $($r[0])"
    if ($r[0] -match '(?:^|\s)-all(?:\s|$)') { Report 'SPF policy' 'PASS' 'HardFail published.' }
    else { Report 'SPF policy' 'WARNING' 'Review enforcement; preserve all legitimate senders.' }
    $n=Count-Spf $domain @()
    if ($n -gt 10) { Report 'SPF lookup budget' 'WARNING' "Conservative recursive count exceeds 10 ($n); evaluate actual sender paths." }
    else { Report 'SPF lookup budget' 'NOT VERIFIED' "Static count $n; sender-specific evaluation, void lookups and syntax not fully validated." }
}
Audit 'DKIM' {
    $d=Get-DkimSigningConfig -Identity $domain -ErrorAction Stop
    if ($d.Enabled -and $d.Selector1KeySize -eq 2048 -and $d.Selector2KeySize -eq 2048) { Report 'DKIM configuration' 'PASS' 'Enabled; both selectors 2048 bit.' }
    else { Report 'DKIM configuration' 'FAIL' 'Not enabled or rotation pending; review Exchange status.' }
    foreach ($i in 1,2) {
        $expected=$d."Selector${i}CNAME"; $actual=@(Query-Dns "selector$i._domainkey.$domain" CNAME)
        if ($expected -and $actual.Count -eq 1 -and $actual[0].TrimEnd('.') -eq $expected.TrimEnd('.')) { Report "DKIM selector $i DNS" 'PASS' 'CNAME matches Exchange.' } else { Report "DKIM selector $i DNS" 'FAIL' 'Missing or mismatched CNAME.' }
    }
}
Audit 'MX' {
    $records=@(Query-Dns $domain MX)
    if ($records.Count -eq 1 -and $records[0] -match '\.s-v1\.mx\.microsoft\.?$') { Report 'MX migration' 'PASS' 'Single DNSSEC-capable Microsoft MX.' } else { Report 'MX migration' 'FAIL' 'Review all MX records; do not remove legitimate gateways blindly.' }
    foreach ($record in $records) {
        $hostName=($record -split '\s+')[1].TrimEnd('.')
        $isMicrosoft=$hostName -match '\.(s-v1\.mx\.microsoft|mail\.protection\.outlook\.com)$'
        $owner=if ($isMicrosoft) {'Microsoft-managed endpoint'} else {'Mail provider endpoint'}
        Audit "IPv6 $hostName" {
            if (@(Query-Dns $hostName AAAA).Count) { Report "IPv6 $hostName" 'NOT VERIFIED' 'AAAA exists; IPv6 SMTP reachability not tested.' } else { Report "IPv6 $hostName" 'FAIL' 'No AAAA record.' }
        }
        Audit "DNSSEC $hostName" {
            Test-ValidatedDns $hostName A "DNSSEC $hostName"
        }
        Audit "DANE $hostName" {
            $tlsa=@(Query-Dns "_25._tcp.$hostName" TLSA)
            if (!$tlsa.Count) { Report "DANE $hostName" 'FAIL' 'No TLSA records found.'; return }
            Test-ValidatedDns "_25._tcp.$hostName" TLSA "DANE TLSA DNSSEC $hostName"
            Report "DANE certificate match $hostName" 'NOT VERIFIED' 'Live certificate association and rollover require external validation.'
        }
        foreach ($check in 'STARTTLS and cipher suites','TLS signature algorithms','TLS certificate key','Post-quantum key exchange') {
            Report "$check ($hostName)" 'NOT VERIFIED' "$owner; use Internet.nl for live protocol tests. Tenant cannot change public Microsoft MX TLS settings."
        }
        if (Get-Command nmap -ErrorAction SilentlyContinue) {
            Write-Host "Optional cipher audit command: nmap -Pn -p 25 --script ssl-enum-ciphers $hostName"
        }
    }
}
Audit 'Domain DNSSEC' {
    Test-ValidatedDns $domain MX 'Domain DNSSEC'
}
Audit 'Nameserver IPv6' {
    foreach ($server in @(Query-Dns $domain NS)) {
        if (@(Query-Dns $server AAAA).Count) { Report "IPv6 $server" 'NOT VERIFIED' 'AAAA exists; reachability not tested.' } else { Report "IPv6 $server" 'FAIL' 'No AAAA record.' }
    }
}
Report 'RPKI' 'NOT VERIFIED' 'Requires current BGP origin and ROA validation for all relevant IP prefixes; use Internet.nl.'
Write-Host "`nExternal validation: https://internet.nl/mail/$domain/"
Write-Host 'No Internet.nl score is inferred from this local audit.'
$script:results | Format-Table -AutoSize -Wrap
$reportPath=Join-Path (Get-Location) ("M365-audit-{0}-{1}.csv" -f $domain,(Get-Date -Format 'yyyyMMdd-HHmmss'))
$script:results | Export-Csv -Path $reportPath -NoTypeInformation -Encoding UTF8
Write-Host "Report: $reportPath"
Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue
