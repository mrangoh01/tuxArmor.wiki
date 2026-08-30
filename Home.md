# TuxArmor Wiki & Security Remediation Guide

This documentation details the audit checks performed by **TuxArmor**, their security implications, and the precise manual commands required to remediate detected findings.

---
## Module 1: User & Authentication Audit

### `AUTH-01`: Root Account UID Verification 
- **Description:** Verifies that only the `root` user possesses UID `0`. 
- **Risk:** Extra non-root accounts assigned UID 0 obtain unrestricted system privileges, creating stealthy backdoor administrative accounts. 
- **Remediation:** Remove or re-assign non-root accounts with UID `0`:
```bash
userdel <unauthorized_user>
```

### `AUTH-03`: Critical Identity File Permissions

- **Description:** Evaluates file permission octals on `/etc/shadow` and `/etc/passwd`.
    
- **Risk:** Overly permissive `/etc/shadow` files allow local accounts to read hashed passwords for offline cracking (e.g., Hashcat/John). Overly permissive `/etc/passwd` permissions allow unauthorized credential manipulation.
    
- **Remediation:**
```bash
chmod 600 /etc/shadow
chmod 644 /etc/passwd
chown root:root /etc/shadow /etc/passwd
```

### `AUTH-04`: Password Expiration Policy (`PASS_MAX_DAYS`)

- **Description:** Audits `/etc/login.defs` to ensure maximum password age does not exceed 90 days.
    
- **Remediation:** Edit `/etc/login.defs`:
```bash
PASS_MAX_DAYS 90
```

## Module 2: File System & SUID Audit

### `SUID-01`: Non-Whitelisted SUID Binaries

- **Description:** Identifies executables with the Set-UID bit set that fall outside the standard system whitelist.
    
- **Risk:** SUID binaries running as `root` can be abused via binary exploitation or GTFOBins techniques to achieve Privilege Escalation.
    
- **Remediation:** Strip the SUID bit from unneeded or high-risk binaries:
```bash
chmod u-s /path/to/binary
```

### `FSTAB-01`: Partition Mount Point Isolation

- **Description:** Ensures temporary or shared filesystems (`/tmp`, `/var/tmp`, `/dev/shm`) have dedicated partition entries in `/etc/fstab`.
    
- **Remediation:** Append hardening flags (`nodev`, `nosuid`, `noexec`) to mount points in `/etc/fstab`:
```bash
tmpfs    /tmp    tmpfs    defaults,noexec,nosuid,nodev    0 0
```

## Module 3: Network Stack Security

### `NET-03`: Interface Binding Restrictions

- **Description:** Detects services bound broadly to `0.0.0.0` instead of `127.0.0.1` or specific interfaces.
    
- **Remediation:** Reconfigure individual service configuration files (e.g., Nginx, SSH, MySQL) to explicitly bind to internal IP addresses.
    

### `NET-04` & `NET-05`: IPv4 Forwarding & TCP SYN Cookies

- **Description:** Verifies kernel network routing behavior and SYN flood protection mechanisms.
    
- **Remediation:** Apply sysctl rules in `/etc/sysctl.d/99-security.conf`:
```bash
net.ipv4.ip_forward = 0
net.ipv4.tcp_syncookies = 1
```
> Apply immediately: `sudo sysctl --system`

## Module 4: OpenSSH Daemon Hardening

### `SSH-01` to `SSH-04`: SSH Security Baseline

- **Description:** Validates direct root login, password authentication enforcement, authentication limits, and X11 forwarding.
    
- **Remediation:** Configure `/etc/ssh/sshd_config` or `/etc/ssh/sshd_config.d/hardening.conf`:
```bash
PermitRootLogin no
PasswordAuthentication no
MaxAuthTries 4
X11Forwarding no
```
> Restart service: `sudo systemctl restart sshd`

## Module 5: Logging Subsystem

### `LOG-01`: Kernel Security Auditing (`auditd`)

- **Description:** Confirms the Linux Audit Daemon (`auditd`) is active.
    
- **Remediation:**
```bash
sudo apt install auditd -y
sudo systemctl enable --now auditd
```

## Module 6: Kernel Hardening

### `SYSCTL-01` to `SYSCTL-04`: Kernel Runtime Parameters

- **Description:** Inspects memory randomizations, routing vulnerabilities, and log buffer access.
    
- **Remediation:** Configure `/etc/sysctl.d/99-tuxarmor.conf`:
```bash
kernel.randomize_va_space = 2
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.rp_filter = 1
kernel.dmesg_restrict = 1
```
> Reload kernel settings: `sudo sysctl --system`