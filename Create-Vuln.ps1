# Create Vulnerable Active Directory Users for Cybersecurity Training
# This script creates three users with intentional security vulnerabilities
# Run this on a Domain Controller with the ActiveDirectory module installed

Import-Module ActiveDirectory -ErrorAction Stop

# Function to generate random names
function Get-RandomName {
    param([string]$Gender)
    
    $MaleNames = @("James", "Robert", "John", "Michael", "David", "William", "Richard", "Thomas", "Christopher", "Daniel")
    $FemaleNames = @("Mary", "Patricia", "Jennifer", "Linda", "Elizabeth", "Barbara", "Susan", "Jessica", "Sarah", "Karen")
    $LastNames = @("Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller", "Davis", "Rodriguez", "Martinez")
    
    if ($Gender -eq "Male") {
        $FirstName = Get-Random -InputObject $MaleNames
    } else {
        $FirstName = Get-Random -InputObject $FemaleNames
    }
    
    $LastName = Get-Random -InputObject $LastNames
    return @{
        FirstName = $FirstName
        LastName = $LastName
        FullName = "$FirstName $LastName"
        Username = "$FirstName.$LastName".ToLower()
    }
}

# Get domain information
$Domain = Get-ADDomain
$DomainDN = $Domain.DistinguishedName
$DefaultOU = "CN=Users,$DomainDN"

Write-Host "Creating vulnerable users for cybersecurity training..." -ForegroundColor Yellow
Write-Host "Domain: $($Domain.DNSRoot)" -ForegroundColor Cyan

# User 1: American Male with weak password
$User1 = Get-RandomName -Gender "Male"
$User1Password = ConvertTo-SecureString "Password123!" -AsPlainText -Force

try {
    New-ADUser -Name $User1.FullName `
               -GivenName $User1.FirstName `
               -Surname $User1.LastName `
               -SamAccountName $User1.Username `
               -UserPrincipalName "$($User1.Username)@$($Domain.DNSRoot)" `
               -Path $DefaultOU `
               -AccountPassword $User1Password `
               -Enabled $true `
               -ChangePasswordAtLogon $false `
               -PasswordNeverExpires $true
    
    Write-Host "✓ Created User 1: $($User1.FullName) ($($User1.Username))" -ForegroundColor Green
    Write-Host "  Password: Password123! (WEAK - for demonstration)" -ForegroundColor Red
} catch {
    Write-Error "Failed to create User 1: $_"
}

# User 2: American Female configured for ASREP-Roasting
$User2 = Get-RandomName -Gender "Female"
$User2Password = ConvertTo-SecureString "Complex@Pass456" -AsPlainText -Force

try {
    New-ADUser -Name $User2.FullName `
               -GivenName $User2.FirstName `
               -Surname $User2.LastName `
               -SamAccountName $User2.Username `
               -UserPrincipalName "$($User2.Username)@$($Domain.DNSRoot)" `
               -Path $DefaultOU `
               -AccountPassword $User2Password `
               -Enabled $true `
               -ChangePasswordAtLogon $false `
               -PasswordNeverExpires $true
    
    # Disable Kerberos pre-authentication to make account vulnerable to ASREP-Roasting
    Set-ADAccountControl -Identity $User2.Username -DoesNotRequirePreAuth $true
    
    Write-Host "✓ Created User 2: $($User2.FullName) ($($User2.Username))" -ForegroundColor Green
    Write-Host "  Pre-auth: DISABLED (VULNERABLE to ASREP-Roasting)" -ForegroundColor Red
} catch {
    Write-Error "Failed to create User 2: $_"
}

# MSSQL Service Account: Kerberoastable service account
$SQLServiceName = Get-RandomName -Gender "Male"
$SQLServiceUsername = "svc-mssql-$($SQLServiceName.FirstName.ToLower())"
$SQLServicePassword = ConvertTo-SecureString "SQLServ!ce@2024" -AsPlainText -Force

try {
    New-ADUser -Name "MSSQL Service - $($SQLServiceName.FullName)" `
               -GivenName $SQLServiceName.FirstName `
               -Surname $SQLServiceName.LastName `
               -SamAccountName $SQLServiceUsername `
               -UserPrincipalName "$SQLServiceUsername@$($Domain.DNSRoot)" `
               -Path $DefaultOU `
               -AccountPassword $SQLServicePassword `
               -Enabled $true `
               -ChangePasswordAtLogon $false `
               -PasswordNeverExpires $true
    
    # Set SPNs to make service account vulnerable to Kerberoasting
    Set-ADUser -Identity $SQLServiceUsername -ServicePrincipalNames @{Add=@(
        "MSSQLSvc/sqlserver.local:1433",
        "MSSQLSvc/sqlserver.local",
        "HTTP/sqlserver.local"
    )}
    
    Write-Host "✓ Created MSSQL Service: $($SQLServiceUsername)" -ForegroundColor Green
    Write-Host "  SPNs: MSSQLSvc/sqlserver.local:1433, MSSQLSvc/sqlserver.local, HTTP/sqlserver.local (VULNERABLE to Kerberoasting)" -ForegroundColor Red
} catch {
    Write-Error "Failed to create MSSQL service account: $_"
}

# User 3: American Female with high privileges
$User3 = Get-RandomName -Gender "Female"
$User3Password = ConvertTo-SecureString "Standard@Pass789" -AsPlainText -Force

try {
    New-ADUser -Name $User3.FullName `
               -GivenName $User3.FirstName `
               -Surname $User3.LastName `
               -SamAccountName $User3.Username `
               -UserPrincipalName "$($User3.Username)@$($Domain.DNSRoot)" `
               -Path $DefaultOU `
               -AccountPassword $User3Password `
               -Enabled $true `
               -ChangePasswordAtLogon $false `
               -PasswordNeverExpires $true
    
    # Add to high-privilege groups (unnecessarily high permissions)
    Add-ADGroupMember -Identity "Domain Admins" -Members $User3.Username
    Add-ADGroupMember -Identity "Enterprise Admins" -Members $User3.Username
    Add-ADGroupMember -Identity "Schema Admins" -Members $User3.Username
    
    Write-Host "✓ Created User 3: $($User3.FullName) ($($User3.Username))" -ForegroundColor Green
    Write-Host "  Groups: Domain Admins, Enterprise Admins, Schema Admins (EXCESSIVE PRIVILEGES)" -ForegroundColor Red
} catch {
    Write-Error "Failed to create User 3: $_"
}

# Computer Account with Unconstrained Delegation (Print Server)
$PrintServerName = "PRINTSERVER01"

try {
    New-ADComputer -Name $PrintServerName `
                   -SamAccountName "$PrintServerName$" `
                   -Path "CN=Computers,$DomainDN" `
                   -Enabled $true `
                   -TrustedForDelegation $true
    
    # Set additional SPNs for the computer
    Set-ADComputer -Identity $PrintServerName -ServicePrincipalNames @{Add=@(
        "RPCSS/$PrintServerName.local",
        "HOST/$PrintServerName.local",
        "HOST/$PrintServerName"
    )}
    
    Write-Host "✓ Created Print Server: $PrintServerName" -ForegroundColor Green
    Write-Host "  Delegation: UNCONSTRAINED (VULNERABLE to delegation attacks)" -ForegroundColor Red
} catch {
    Write-Error "Failed to create Print Server: $_"
}

# Service Account with Constrained Delegation
$WebServiceName = Get-RandomName -Gender "Male"
$WebServiceUsername = "svc-web-$($WebServiceName.FirstName.ToLower())"
$WebServicePassword = ConvertTo-SecureString "WebServ!ce@2024" -AsPlainText -Force

try {
    New-ADUser -Name "Web Service - $($WebServiceName.FullName)" `
               -SamAccountName $WebServiceUsername `
               -UserPrincipalName "$WebServiceUsername@$($Domain.DNSRoot)" `
               -Path $DefaultOU `
               -AccountPassword $WebServicePassword `
               -Enabled $true `
               -TrustedToAuthForDelegation $true `
               -ChangePasswordAtLogon $false `
               -PasswordNeverExpires $true

    # Configure constrained delegation to specific services
    Set-ADUser -Identity $WebServiceUsername -Add @{
        'msDS-AllowedToDelegateTo' = @(
            'CIFS/fileserver.local',
            'HTTP/webserver.local',
            'MSSQLSvc/sqlserver.local:1433'
        )
    }

    # Set SPN for the service account
    Set-ADUser -Identity $WebServiceUsername -ServicePrincipalNames @{Add="HTTP/webservice.local"}
    
    Write-Host "✓ Created Web Service: $WebServiceUsername" -ForegroundColor Green
    Write-Host "  Delegation: CONSTRAINED to CIFS/HTTP/MSSQL (VULNERABLE to S4U attacks)" -ForegroundColor Red
} catch {
    Write-Error "Failed to create Web Service account: $_"
}

# Target computer for Resource-Based Constrained Delegation (RBCD)
$TargetServerName = "WEBAPP01"

try {
    New-ADComputer -Name $TargetServerName `
                   -SamAccountName "$TargetServerName$" `
                   -Path "CN=Computers,$DomainDN" `
                   -Enabled $true

    # Configure RBCD - allow delegation FROM the web service account
    $WebServiceAccount = Get-ADUser -Identity $WebServiceUsername
    Set-ADComputer -Identity $TargetServerName -PrincipalsAllowedToDelegateToAccount $WebServiceAccount
    
    Write-Host "✓ Created RBCD Target: $TargetServerName" -ForegroundColor Green
    Write-Host "  RBCD: Allows delegation FROM $WebServiceUsername (VULNERABLE to RBCD abuse)" -ForegroundColor Red
} catch {
    Write-Error "Failed to create RBCD target server: $_"
}

# Computer Account vulnerable to PrinterBug/MS-RPRN
$VulnPrintServerName = "PRINTSVR02"

try {
    New-ADComputer -Name $VulnPrintServerName `
                   -SamAccountName "$VulnPrintServerName$" `
                   -Path "CN=Computers,$DomainDN" `
                   -Enabled $true `
                   -TrustedForDelegation $true

    # Set Print Server SPNs
    Set-ADComputer -Identity $VulnPrintServerName -ServicePrincipalNames @{Add=@(
        "RPCSS/$VulnPrintServerName.local",
        "HOST/$VulnPrintServerName.local",
        "TERMSRV/$VulnPrintServerName.local",
        "RestrictedKrbHost/$VulnPrintServerName.local"
    )}

    # Add to Print Operators group
    Add-ADGroupMember -Identity "Print Operators" -Members "$VulnPrintServerName$" -ErrorAction SilentlyContinue
    
    Write-Host "✓ Created PrinterBug Target: $VulnPrintServerName" -ForegroundColor Green
    Write-Host "  PrinterBug: VULNERABLE to MS-RPRN coercion attacks" -ForegroundColor Red
} catch {
    Write-Error "Failed to create PrinterBug vulnerable server: $_"
}

Write-Host "`n=== SUMMARY ===" -ForegroundColor Yellow
Write-Host "Created 8 accounts with intentional vulnerabilities:" -ForegroundColor White
Write-Host "1. $($User1.Username) - Weak password" -ForegroundColor Cyan
Write-Host "2. $($User2.Username) - ASREP-Roastable" -ForegroundColor Cyan  
Write-Host "3. $SQLServiceUsername - Kerberoastable MSSQL service" -ForegroundColor Cyan
Write-Host "4. $($User3.Username) - Excessive privileges" -ForegroundColor Cyan
Write-Host "5. $PrintServerName$ - Unconstrained delegation" -ForegroundColor Cyan
Write-Host "6. $WebServiceUsername - Constrained delegation" -ForegroundColor Cyan
Write-Host "7. $TargetServerName$ - RBCD target" -ForegroundColor Cyan
Write-Host "8. $VulnPrintServerName$ - PrinterBug vulnerable" -ForegroundColor Cyan
Write-Host "`nThese accounts are for TRAINING PURPOSES ONLY!" -ForegroundColor Red
Write-Host "Ensure this is running in an isolated lab environment." -ForegroundColor Red

# Display vulnerability summary table
Write-Host "`n=== VULNERABILITY SUMMARY TABLE ===" -ForegroundColor Yellow
$VulnTable = @"

┌─────────────────────────┬─────────────────────┬─────────────────────────┬──────────────────────────────────────┐
│ Account/Computer        │ Password            │ Vulnerability           │ Key Features                         │
├─────────────────────────┼─────────────────────┼─────────────────────────┼──────────────────────────────────────┤
│ $($User1.Username.PadRight(23)) │ Password123!        │ Weak Password           │ Easy brute force, common pattern    │
├─────────────────────────┼─────────────────────┼─────────────────────────┼──────────────────────────────────────┤
│ $($User2.Username.PadRight(23)) │ Complex@Pass456     │ ASREP-Roasting          │ Pre-auth disabled, offline cracking │
├─────────────────────────┼─────────────────────┼─────────────────────────┼──────────────────────────────────────┤
│ $($SQLServiceUsername.PadRight(23)) │ SQLServ!ce@2024     │ Kerberoasting           │ Multiple SPNs, service account      │
├─────────────────────────┼─────────────────────┼─────────────────────────┼──────────────────────────────────────┤
│ $($User3.Username.PadRight(23)) │ Standard@Pass789    │ Privilege Escalation    │ Domain/Enterprise/Schema Admin      │
├─────────────────────────┼─────────────────────┼─────────────────────────┼──────────────────────────────────────┤
│ $($PrintServerName + '

# Optional: Create a simple report file
$ReportPath = "C:\temp\vulnerable_users_report.txt"
$ReportContent = @"
Vulnerable AD Accounts Created - $(Get-Date)
=============================================

User 1: $($User1.FullName) ($($User1.Username))
- Vulnerability: Weak password
- Password: Password123!
- Risk: Easy to crack via brute force

User 2: $($User2.FullName) ($($User2.Username))  
- Vulnerability: ASREP-Roastable
- Pre-authentication: DISABLED
- Password: Complex@Pass456
- Risk: AS-REP hash can be requested without authentication and cracked offline

MSSQL Service: $SQLServiceUsername
- Vulnerability: Kerberoastable service account
- SPNs: MSSQLSvc/sqlserver.local:1433, MSSQLSvc/sqlserver.local, HTTP/sqlserver.local
- Password: SQLServ!ce@2024
- Risk: TGS ticket can be requested and cracked offline

User 3: $($User3.FullName) ($($User3.Username))
- Vulnerability: Excessive privileges
- Groups: Domain Admins, Enterprise Admins, Schema Admins
- Password: Standard@Pass789
- Risk: Account compromise = full domain compromise

Print Server: $PrintServerName$
- Vulnerability: Unconstrained Delegation
- SPNs: RPCSS, HOST services
- Risk: Can impersonate any user to any service, TGT extraction

Web Service: $WebServiceUsername
- Vulnerability: Constrained Delegation  
- Delegated Services: CIFS/fileserver.local, HTTP/webserver.local, MSSQLSvc/sqlserver.local:1433
- Password: WebServ!ce@2024
- Risk: S4U2Self/S4U2Proxy abuse for impersonation

RBCD Target: $TargetServerName$
- Vulnerability: Resource-Based Constrained Delegation
- Allows delegation FROM: $WebServiceUsername
- Risk: RBCD abuse for lateral movement

PrinterBug Target: $VulnPrintServerName$
- Vulnerability: MS-RPRN/PrinterBug coercion
- SPNs: RPCSS, HOST, TERMSRV, RestrictedKrbHost
- Risk: Authentication coercion attacks

ATTACK CHAINS:
1. PrinterBug -> Force authentication to unconstrained delegation server
2. Unconstrained Delegation -> Extract TGTs from memory 
3. Constrained Delegation -> Impersonate users to specific services
4. RBCD -> Abuse resource-based delegation for lateral movement
5. Kerberoasting -> Crack service account passwords offline
6. ASREP-Roasting -> Crack user passwords without authentication

NOTE: These accounts are for cybersecurity training only!
"@

try {
    New-Item -Path "C:\temp" -ItemType Directory -Force -ErrorAction SilentlyContinue
    $ReportContent | Out-File -FilePath $ReportPath -Encoding UTF8
    Write-Host "`n✓ Report saved to: $ReportPath" -ForegroundColor Green
} catch {
    Write-Warning "Could not create report file: $_"
}).PadRight(23) │ N/A (Computer)      │ Unconstrained Deleg.    │ Can impersonate any user to any SPN │
├─────────────────────────┼─────────────────────┼─────────────────────────┼──────────────────────────────────────┤
│ $($WebServiceUsername.PadRight(23)) │ WebServ!ce@2024     │ Constrained Delegation  │ S4U2Self/S4U2Proxy to specific SPNs │
├─────────────────────────┼─────────────────────┼─────────────────────────┼──────────────────────────────────────┤
│ $($TargetServerName + '

# Optional: Create a simple report file
$ReportPath = "C:\temp\vulnerable_users_report.txt"
$ReportContent = @"
Vulnerable AD Users Created - $(Get-Date)
==========================================

User 1: $($User1.FullName) ($($User1.Username))
- Vulnerability: Weak password
- Password: Password123!
- Risk: Easy to crack via brute force

User 2: $($User2.FullName) ($($User2.Username))  
- Vulnerability: ASREP-Roastable
- Pre-authentication: DISABLED
- Risk: AS-REP hash can be requested without authentication and cracked offline

MSSQL Service: $SQLServiceUsername
- Vulnerability: Kerberoastable service account
- SPNs: MSSQLSvc/sqlserver.local:1433, MSSQLSvc/sqlserver.local, HTTP/sqlserver.local
- Risk: TGS ticket can be requested and cracked offline

User 3: $($User3.FullName) ($($User3.Username))
- Vulnerability: Excessive privileges
- Groups: Domain Admins, Enterprise Admins, Schema Admins
- Risk: Account compromise = full domain compromise

NOTE: These accounts are for cybersecurity training only!
"@

try {
    New-Item -Path "C:\temp" -ItemType Directory -Force -ErrorAction SilentlyContinue
    $ReportContent | Out-File -FilePath $ReportPath -Encoding UTF8
    Write-Host "`n✓ Report saved to: $ReportPath" -ForegroundColor Green
} catch {
    Write-Warning "Could not create report file: $_"
}).PadRight(23) │ N/A (Computer)      │ RBCD Target             │ Accepts delegation from web service │
├─────────────────────────┼─────────────────────┼─────────────────────────┼──────────────────────────────────────┤
│ $($VulnPrintServerName + '

# Optional: Create a simple report file
$ReportPath = "C:\temp\vulnerable_users_report.txt"
$ReportContent = @"
Vulnerable AD Users Created - $(Get-Date)
==========================================

User 1: $($User1.FullName) ($($User1.Username))
- Vulnerability: Weak password
- Password: Password123!
- Risk: Easy to crack via brute force

User 2: $($User2.FullName) ($($User2.Username))  
- Vulnerability: ASREP-Roastable
- Pre-authentication: DISABLED
- Risk: AS-REP hash can be requested without authentication and cracked offline

MSSQL Service: $SQLServiceUsername
- Vulnerability: Kerberoastable service account
- SPNs: MSSQLSvc/sqlserver.local:1433, MSSQLSvc/sqlserver.local, HTTP/sqlserver.local
- Risk: TGS ticket can be requested and cracked offline

User 3: $($User3.FullName) ($($User3.Username))
- Vulnerability: Excessive privileges
- Groups: Domain Admins, Enterprise Admins, Schema Admins
- Risk: Account compromise = full domain compromise

NOTE: These accounts are for cybersecurity training only!
"@

try {
    New-Item -Path "C:\temp" -ItemType Directory -Force -ErrorAction SilentlyContinue
    $ReportContent | Out-File -FilePath $ReportPath -Encoding UTF8
    Write-Host "`n✓ Report saved to: $ReportPath" -ForegroundColor Green
} catch {
    Write-Warning "Could not create report file: $_"
}).PadRight(23) │ N/A (Computer)      │ PrinterBug/MS-RPRN      │ Forces auth via print spooler RPC  │
└─────────────────────────┴─────────────────────┴─────────────────────────┴──────────────────────────────────────┘

"@

Write-Host $VulnTable -ForegroundColor White

# Optional: Create a simple report file
$ReportPath = "C:\temp\vulnerable_users_report.txt"
$ReportContent = @"
Vulnerable AD Users Created - $(Get-Date)
==========================================

User 1: $($User1.FullName) ($($User1.Username))
- Vulnerability: Weak password
- Password: Password123!
- Risk: Easy to crack via brute force

User 2: $($User2.FullName) ($($User2.Username))  
- Vulnerability: ASREP-Roastable
- Pre-authentication: DISABLED
- Risk: AS-REP hash can be requested without authentication and cracked offline

MSSQL Service: $SQLServiceUsername
- Vulnerability: Kerberoastable service account
- SPNs: MSSQLSvc/sqlserver.local:1433, MSSQLSvc/sqlserver.local, HTTP/sqlserver.local
- Risk: TGS ticket can be requested and cracked offline

User 3: $($User3.FullName) ($($User3.Username))
- Vulnerability: Excessive privileges
- Groups: Domain Admins, Enterprise Admins, Schema Admins
- Risk: Account compromise = full domain compromise

NOTE: These accounts are for cybersecurity training only!
"@

try {
    New-Item -Path "C:\temp" -ItemType Directory -Force -ErrorAction SilentlyContinue
    $ReportContent | Out-File -FilePath $ReportPath -Encoding UTF8
    Write-Host "`n✓ Report saved to: $ReportPath" -ForegroundColor Green
} catch {
    Write-Warning "Could not create report file: $_"
}
