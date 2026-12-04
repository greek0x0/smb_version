# smb_version

Gets the Samba / SMB server version from a host, e.g. `Samba 2.2.1a`.

It is a single static binary that talks SMB1 itself. It doesn't need `tcpdump`, `smbclient`, `sudo` or any libraries, and every network step has a timeout so it never hangs.

## Files

| File | Use |
|---|---|
| `smb_version` | Linux x86-64 (normal Kali) |
| `smb_version_arm64` | Linux ARM64 (Kali on Apple Silicon / Raspberry Pi) |
| `main.go` | Source code |

Check which one you need with `uname -m`:

- `x86_64` means use `smb_version`.
- `aarch64` means use `smb_version_arm64`.

## Install

```bash
chmod +x smb_version
```

Optional, to run it from anywhere:

```bash
sudo cp smb_version /usr/local/bin/
```

## Usage

```bash
./smb_version 192.168.8.173
```

Only try port 139:

```bash
./smb_version -p 139 192.168.8.173
```

Slow network (10 second timeout):

```bash
./smb_version -t 10 192.168.8.173
```

Verbose (hex dump of server replies):

```bash
./smb_version -v 192.168.8.173
```

| Flag | Default | Meaning |
|---|---|---|
| `-p` | `139,445` | Ports to try, comma-separated |
| `-t` | `5` | Timeout per step, in seconds |
| `-v` | off | Show raw SMB replies |

## Example output

```
[*] NetBIOS name: TESTBOX  workgroup: TESTGRP
[*] Trying 192.168.8.173:139
    dialect      : NT LM 0.12
    domain       : TESTGRP
    server name  : TESTBOX
    native OS    : Unix
    native LanMan: Samba 2.2.1a
    primary dom  : TESTGRP

[+] VERSION: Samba 2.2.1a
```

## Reading the result

| Output | Meaning |
|---|---|
| `[+] VERSION: Samba x.y.z` | That is the version |
| `server rejected all SMB1 dialects` | SMB1 is off, so this is modern Samba/Windows, **not** Samba 2.x |
| `connection refused` / `i/o timeout` | Port closed or filtered; check your VPN or route |

Exit codes: `0` found, `1` not found, `2` bad usage, `3` global timeout.

## How it works

1. Sends a NetBIOS name query (UDP 137) to learn the server's name.
2. Opens a NetBIOS session (139) or a direct TCP connection (445).
3. Sends an SMB1 NEGOTIATE offering old dialects (LANMAN1.0 to NT LM 0.12).
4. Sends an anonymous SESSION_SETUP (or guest if that fails). The server replies with its NativeOS and NativeLanMan strings, which hold the Samba version.

## Rebuild from source

With Go installed:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o smb_version .
```

With Docker only:

```bash
docker run --rm -v "$PWD":/src -w /src golang:1.22 sh -c 'CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o smb_version .'
```

Only use this against systems you are authorised to test.
