# Task 7: Vulnerability Scanning with Nikto

## Objective
Use Nikto to perform a vulnerability scan on a local Apache web server and analyze the results to identify potential security issues.

---

## Tools Used
- **Nikto v2.5.0** — Web Server Vulnerability Scanner
- **Apache 2.4.67** — Target Web Server
- **Kali Linux 2025.3** — Operating System
- **Oracle VirtualBox** — Virtual Machine Platform

---

## What is Nikto?
Nikto is an open-source web server scanner that performs comprehensive tests against web servers for multiple items including:
- Over 6700 potentially dangerous files/programs
- Checks for outdated versions of over 1250 servers
- Version specific problems on over 270 servers
- Missing security headers
- Insecure server configurations
- Exposed sensitive files and directories

---

## Scan Details

| Field | Value |
|-------|-------|
| Tool | Nikto v2.5.0 |
| Target IP | 127.0.0.1 |
| Target Hostname | localhost |
| Target Port | 80 (HTTP) |
| Web Server | Apache/2.4.67 (Debian) |
| Scan Start | 2026-06-15 06:49:17 (GMT-4) |
| Scan End | 2026-06-15 06:49:35 (GMT-4) |
| Duration | 18 seconds |
| Total Requests | 7850 |
| Issues Found | 6 items |
| Errors | 0 |

---

## Scan Command Used
```bash
nikto -h localhost -o nikto_scan_results.txt
```

### Command Flags Explained
| Flag | Meaning |
|------|---------|
| `-h localhost` | Target host to scan |
| `-o nikto_scan_results.txt` | Save output to text file |

---

## Scan Findings — 6 Security Issues Found

### Finding 1: Missing X-Frame-Options Header
```
+ /: The anti-clickjacking X-Frame-Options header is not present.
```
**Severity:** Medium

**What it means:**
The X-Frame-Options HTTP header is missing. This header prevents the web page from being embedded in an iframe on another website.

**Risk:**
Without this header, the site is vulnerable to **Clickjacking attacks** where attackers trick users into clicking on hidden elements by overlaying the site in a transparent iframe.

**Fix:**
Add this to Apache configuration:
```apache
Header always append X-Frame-Options SAMEORIGIN
```

---

### Finding 2: Missing X-Content-Type-Options Header
```
+ /: The X-Content-Type-Options header is not set.
```
**Severity:** Medium

**What it means:**
The X-Content-Type-Options header is not configured. This header prevents browsers from MIME-sniffing a response away from the declared content type.

**Risk:**
Attackers could upload files with misleading MIME types to execute malicious scripts in the browser, leading to **MIME Confusion Attacks**.

**Fix:**
Add to Apache configuration:
```apache
Header set X-Content-Type-Options "nosniff"
```

---

### Finding 3: Server Leaking Inodes via ETags
```
+ /: Server may leak inodes via ETags, header found with file /,
  inode: 29cf, size: 6
```
**Severity:** Low

**What it means:**
Apache is revealing internal inode numbers through ETag headers. Inode numbers are internal file system identifiers that could be used to identify files across requests.

**Risk:**
Leaking inode information can help attackers:
- Map the server's file system
- Identify file locations
- Fingerprint the server more accurately

**Fix:**
Modify Apache ETag configuration:
```apache
FileETag MTime Size
```

---

### Finding 4: HTTP OPTIONS Method Enabled
```
+ OPTIONS: Allowed HTTP Methods: GET, POST, OPTIONS, HEAD
```
**Severity:** Medium

**What it means:**
The OPTIONS HTTP method is enabled, allowing anyone to query which HTTP methods the server supports.

**Risk:**
- Reveals server capabilities to attackers
- Can be used for reconnaissance
- Some methods like PUT or DELETE could enable unauthorized file uploads or deletions

**Fix:**
Disable unnecessary HTTP methods in Apache:
```apache
<LimitExcept GET POST HEAD>
    deny from all
</LimitExcept>
```

---

### Finding 5: /server-status Page Exposed
```
+ /server-status: This reveals Apache information. OSVDB-561
```
**Severity:** High ⚠️

**What it means:**
Apache's server-status page is publicly accessible. This page displays detailed real-time information about the web server including:
- Current requests being processed
- Worker threads status
- Server uptime
- CPU usage
- Recent request URLs

**Risk:**
This is a significant information disclosure vulnerability. Attackers can:
- Monitor all requests being made to the server
- Identify other users and their activities
- Gather intelligence for further attacks
- Identify internal IP addresses and paths

**Fix:**
Restrict access to server-status in Apache config:
```apache
<Location /server-status>
    SetHandler server-status
    Require ip 127.0.0.1
    Require ip ::1
</Location>
```

---

### Finding 6: /test.php File Found
```
+ /test.php: This might be interesting.
```
**Severity:** Medium

**What it means:**
A file named test.php was found on the web server. This is a file we created earlier during setup to test PHP functionality.

**Risk:**
Test files left on production servers can:
- Reveal server configuration (phpinfo())
- Expose PHP version information
- Provide attackers with useful reconnaissance data
- Potentially contain vulnerable code

**Fix:**
Remove test files from web server:
```bash
sudo rm /var/www/html/test.php
```

---

## Summary of Findings

| # | Finding | Severity | Fix Priority |
|---|---------|----------|-------------|
| 1 | Missing X-Frame-Options header | Medium | High |
| 2 | Missing X-Content-Type-Options | Medium | High |
| 3 | Server leaking inodes via ETags | Low | Medium |
| 4 | HTTP OPTIONS method enabled | Medium | Medium |
| 5 | /server-status page exposed | High | Immediate |
| 6 | /test.php file found | Medium | Immediate |

---

## Remediation Steps

### Immediate Actions (Do Today)
```bash
# 1. Remove test.php file
sudo rm /var/www/html/test.php

# 2. Restrict server-status page
sudo nano /etc/apache2/apache2.conf
# Add: Require ip 127.0.0.1 inside Location /server-status block

# 3. Restart Apache after changes
sudo systemctl restart apache2
```

### Short-term Actions (This Week)
```bash
# Enable mod_headers for security headers
sudo a2enmod headers

# Add security headers to Apache config
sudo nano /etc/apache2/conf-available/security-headers.conf
```

Add these lines:
```apache
Header always set X-Frame-Options "SAMEORIGIN"
Header always set X-Content-Type-Options "nosniff"
Header always set X-XSS-Protection "1; mode=block"
Header always set Referrer-Policy "strict-origin-when-cross-origin"
FileETag MTime Size
```

```bash
# Enable the configuration
sudo a2enconf security-headers
sudo systemctl restart apache2
```

### Verify Fixes
```bash
# Re-run Nikto after fixes to verify
nikto -h localhost -o nikto_scan_results_after_fix.txt
```

---

## Security Headers Checklist

| Header | Status | Priority |
|--------|--------|----------|
| X-Frame-Options | ❌ Missing | High |
| X-Content-Type-Options | ❌ Missing | High |
| Content-Security-Policy | ❌ Missing | High |
| X-XSS-Protection | ❌ Missing | Medium |
| Strict-Transport-Security | ❌ Missing | Medium |
| Referrer-Policy | ❌ Missing | Low |

---

## About Nikto Scanning

### What Nikto Can Detect
- Missing security headers
- Exposed sensitive files and directories
- Default/test files left on server
- Outdated server software
- Insecure server configurations
- Known CVE vulnerabilities
- HTTP method misconfigurations

### Nikto Limitations
- Not stealthy — generates lots of traffic
- Can trigger IDS/IPS alerts
- Does not exploit vulnerabilities (only identifies)
- May produce false positives
- Should only be run on authorized systems

---

## Screenshots
![Nikto Scan Output](nikto_screenshot.jpg)

---

## Files in This Repository

| File | Description |
|------|-------------|
| `nikto_scan_results.txt` | Raw Nikto scan output |
| `README.md` | Full explanation of scan findings |
| `nikto_screenshot.jpg` | Screenshot of Nikto scan in terminal |

---

## Conclusion
The Nikto scan of the local Apache web server revealed **6 security issues** ranging from missing security headers to an exposed server-status page. The most critical finding was the publicly accessible `/server-status` page which reveals sensitive server information. All findings have documented remediation steps that should be implemented immediately to improve the server's security posture.

> ⚠️ This scan was performed on a local test server (localhost) in a controlled environment for educational purposes only. Always obtain proper authorization before scanning any web server.
