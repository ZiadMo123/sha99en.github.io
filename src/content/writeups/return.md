---
title: "HTB Return - Writeup"
date: 2026-12-02
summary: "Printer LDAP credential exposure and Server Operators service permissions."
category: "Hack The Box"
os: "Windows"
difficulty: "Easy"
tags: ["LDAP", "WinRM", "Server Operators"]
status: "retired"
draft: false
---

![Return machine icon](../../images/return/machine-icon.png)

## Enumeration

I started by scanning the available services.

```bash
nmap 10.129.95.241 -Pn -sV -T 5
```

```text
Nmap scan report for 10.129.95.241
Host is up (0.21s latency).
Not shown: 987 closed tcp ports (reset)
PORT     STATE SERVICE       VERSION
53/tcp   open  domain        Simple DNS Plus
80/tcp   open  http          Microsoft IIS httpd 10.0
88/tcp   open  kerberos-sec  Microsoft Windows Kerberos (server time: 2026-08-05 11:55:36Z)
135/tcp  open  msrpc         Microsoft Windows RPC
139/tcp  open  netbios-ssn   Microsoft Windows netbios-ssn
389/tcp  open  ldap          Microsoft Windows Active Directory LDAP (Domain: return.local, Site: Default-First-Site-Name)
445/tcp  open  microsoft-ds?
464/tcp  open  kpasswd5?
593/tcp  open  ncacn_http    Microsoft Windows RPC over HTTP 1.0
636/tcp  open  tcpwrapped
3268/tcp open  ldap          Microsoft Windows Active Directory LDAP (Domain: return.local, Site: Default-First-Site-Name)
3269/tcp open  tcpwrapped
5985/tcp open  http          Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)
Service Info: Host: PRINTER; OS: Windows; CPE: cpe:/o:microsoft:windows
```

The LDAP and Kerberos services indicated a domain controller, and WinRM was available. I opened the IIS website first and found a printer administration panel.

![HTB printer administration panel](../../images/return/01-printer-panel.png)

The Settings tab exposed an editable server address, LDAP port and service account username. The password field was masked.

![Printer LDAP settings](../../images/return/02-settings.png)

I initially tried changing the password directly, but the new value did not allow me to authenticate over SMB or WinRM.

## Initial access

Rather than changing the password, I tested whether the printer would use its existing credentials when connecting to a different LDAP server. I changed the server address to my VPN IP and left the LDAP port and username unchanged.

![Modified printer server address](../../images/return/03-modified-settings.png)

I monitored the connection with the listener documented in my screenshot. My listener received an LDAP connection containing the `return\svc-printer` account and its existing password. The password is redacted in the screenshot.

![LDAP connection from the printer with password redacted](../../images/return/04-ldap-connection.png)

Using the recovered credentials, I authenticated through WinRM as `svc-printer` and obtained the user flag.

## Privilege escalation

I checked the account's group memberships.

```powershell
whoami /groups
```

```text
GROUP INFORMATION
-----------------
Group Name                            Type             SID          Attributes
===================================== ================ ============ ==============================================
Everyone                              Well-known group S-1-1-0      Mandatory group, Enabled by default, Enabled group
BUILTIN\Server Operators              Alias            S-1-5-32-549 Mandatory group, Enabled by default, Enabled group
BUILTIN\Print Operators               Alias            S-1-5-32-550 Mandatory group, Enabled by default, Enabled group
BUILTIN\Remote Management Users       Alias            S-1-5-32-580 Mandatory group, Enabled by default, Enabled group
<snip>
```

The important finding was the `Server Operators` membership. This group can manage services on a domain controller. In this lab, the account could modify the `VMTools` service configuration and control its execution. I used that access to test whether the service could perform a privileged group-membership change.

The service was already stopped:

```text
SERVICE_NAME: VMTools
        TYPE               : 10  WIN32_OWN_PROCESS
        STATE              : 1  STOPPED
        WIN32_EXIT_CODE    : 0  (0x0)
        SERVICE_EXIT_CODE  : 0  (0x0)
        CHECKPOINT         : 0x0
        WAIT_HINT          : 0x0
```

Starting the modified service returned an error:

```text
[SC] StartService FAILED 1053:
The service did not respond to the start or control request in a timely fashion.
```

An error from the service controller does not necessarily mean the configured process did not run. I checked the Administrators group rather than assuming that the attempt had failed.

```powershell
net localgroup administrators
```

```text
Alias name     administrators
Comment        Administrators have complete and unrestricted access to the computer/domain
Members
-------------------------------------------------------------------------------
Administrator
Domain Admins
Enterprise Admins
svc-printer
The command completed successfully.
```

The `svc-printer` account was now an administrator. I disconnected and authenticated again through Evil-WinRM to obtain a new logon token with the updated membership, then successfully read `root.txt`.
