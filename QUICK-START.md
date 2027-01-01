# OIDC PAM Authentication - Quick Start Guide

This guide will help you quickly set up and test the OIDC PAM authentication system in your environment.

## ⚠️ Alpha Release Notice

This is an **alpha release** intended for testing and evaluation purposes only. Do not use in production environments without thorough testing and security review.

## Prerequisites

### System Requirements
- Linux system with PAM support (Ubuntu 20.04+, CentOS 8+, RHEL 8+)
- Go 1.21+ (for building from source)
- Docker and Docker Compose (for `make test-e2e`)
- Root or sudo access for PAM configuration

### OIDC Provider
You'll need an OIDC provider configured with:
- Device authorization flow support
- User groups/roles for authorization
- SSH public key attributes (for SSH authentication)

## Quick Installation

### Option 1: Download Pre-built Binaries

```bash
# Download the latest alpha release
curl -L https://github.com/yourusername/oidc-pam/releases/latest/download/oidc-pam-linux-amd64.tar.gz -o oidc-pam.tar.gz

# Extract and install
tar -xzf oidc-pam.tar.gz
sudo ./install.sh
```

### Option 2: Build from Source

```bash
# Clone the repository
git clone https://github.com/yourusername/oidc-pam.git
cd oidc-pam

# Build the project
make build

# Install binaries
sudo make install
```

## Quick Test Setup

### 1. See it work before installing anything

```bash
# Real sshd, real PAM stack, real broker, a fake issuer, in Docker
make test-e2e
```

Every case is an actual SSH login against the built `pam_oidc.so`, so this is
also the fastest way to see what a device-flow login looks like end to end. See
[test/e2e/README.md](test/e2e/README.md).

For the steps below you need an OIDC provider of your own with the device
authorization flow enabled — any of Keycloak, Okta, Entra ID, Auth0 or Google
will do. `configs/production/` has a worked example per provider.

### 2. Configure OIDC Broker

```bash
# Copy example configuration
sudo cp configs/production/broker-minimal.yaml /etc/oidc-auth/broker.yaml

# Point it at your provider
sudo nano /etc/oidc-auth/broker.yaml
```

Update the configuration:
```yaml
oidc:
  providers:
    - name: "primary"
      issuer: "https://your-oidc-provider.example.com"
      client_id: "oidc-pam-client"
      client_secret: "your-client-secret"
      scopes: ["openid", "email", "profile", "groups"]

server:
  log_level: "info"

security:
  # base64-encoded 32-byte key, from `oidc-admin gen-key`
  token_encryption_key: "REPLACE-with-output-of-oidc-admin-gen-key"
```

The broker refuses to start on a key it does not read, naming the key and its
path, so a typo or a setting from an older guide cannot sit in the file doing
nothing.

### 3. Start OIDC Broker

```bash
# Start the broker
sudo systemctl start oidc-auth-broker

# Check status
sudo systemctl status oidc-auth-broker

# View logs
sudo journalctl -u oidc-auth-broker -f
```

### 4. Test Authentication

```bash
# Confirm the broker is up and which providers it loaded (requires root: the
# broker socket accepts uid 0 only)
sudo oidc-admin status

# Test with SSH (if configured)
ssh testuser@localhost
```

## Basic Configuration

### 1. OIDC Provider Configuration

Edit `/etc/oidc-auth/broker.yaml`:

```yaml
oidc:
  providers:
    - name: "primary"
      issuer: "https://your-oidc-provider.com"
      client_id: "your-client-id"
      client_secret: "your-client-secret"
      scopes: ["openid", "email", "profile", "groups"]

authentication:
  token_lifetime: "8h"
  policies:
    # "default" applies to every host; any other name must match this host's
    # name. See configs/CONFIGURATION-GUIDE.md, "Authentication Policies".
    default:
      require_groups: ["users"]
      max_session_duration: "8h"

server:
  log_level: "info"

security:
  # base64-encoded 32-byte key, from `oidc-admin gen-key`
  token_encryption_key: "REPLACE-with-output-of-oidc-admin-gen-key"

audit:
  enabled: true
  outputs:
    - type: "file"
      path: "/var/log/oidc-auth/audit.log"
```

### 2. PAM Configuration

For SSH authentication, edit `/etc/pam.d/ssh` — that one service's file, not
`/etc/pam.d/common-auth` or `/etc/pam.d/system-auth`, which every service on the
host `@includes`:

```
# OIDC authentication. This is OIDC-only: nothing may follow `requisite
# pam_deny.so`, which returns to sshd immediately, so a pam_unix.so line here
# would never be reached. Keep SSH public-key access as the break-glass path,
# or drop pam_deny.so -- see configs/pam/README.md.
auth    sufficient  pam_oidc.so
auth    requisite   pam_deny.so

# Account management. pam_oidc.so returns PAM_IGNORE here and decides nothing;
# it must be `optional`, never `sufficient`, and a real account module has to
# follow it.
account optional    pam_oidc.so
account required    pam_unix.so

# Session management
session required    pam_unix.so
session optional    pam_oidc.so
```

The device flow needs a terminal to print the verification URL on and a user
waiting in front of it, so `pam_oidc.so` belongs only in the stack of a service
that has both. `sshd` is the only one CI exercises end-to-end.

### 3. SSH Configuration

Edit `/etc/ssh/sshd_config`:

```
# Enable PAM authentication
UsePAM yes

# The device-flow prompt is delivered over keyboard-interactive authentication.
# Called ChallengeResponseAuthentication before OpenSSH 8.7, which still accepts
# the old name as a deprecated alias.
KbdInteractiveAuthentication yes

# Required, not just tidy. sshd's password method also runs the PAM stack, with a
# conversation that answers the module's "Press Enter" prompt with the password
# the client sent and shows the user nothing, so a login by that method starts a
# device flow nobody can see and waits out its timeout.
PasswordAuthentication no
PubkeyAuthentication yes
```

Restart SSH service:
```bash
sudo systemctl restart sshd
```

## Testing

### 1. Test OIDC Provider Connectivity

```bash
# Test OIDC discovery
curl -k https://your-oidc-provider.com/.well-known/openid-configuration

# Test broker connectivity
sudo systemctl status oidc-auth-broker
```

### 2. Test Authentication Flow

```bash
sudo oidc-admin status

# Expected output:
# Broker Status: RUNNING
# Version:       v0.4.2
# Started:       2026-01-01 09:00:00
# Uptime:        3h 12m
# Sessions:      2 active, 0 pending
# Providers:     okta-corporate
```

A device flow the user started but never completed shows up as a **pending**
session, which is what an apparently hanging login looks like:

```bash
sudo oidc-admin sessions
```

### 3. Test SSH Authentication

```bash
# Test SSH connection
ssh your-oidc-username@localhost

# Expected flow:
# 1. SSH prompts for authentication
# 2. OIDC device flow initiated
# 3. User visits verification URL
# 4. User enters code and authenticates
# 5. SSH session established
```

## Troubleshooting

### Common Issues

#### 1. Broker Won't Start
```bash
# Check broker logs
sudo journalctl -u oidc-auth-broker -f

# Check configuration
sudo oidc-auth-broker --config /etc/oidc-auth/broker.yaml --validate
```

#### 2. Authentication Fails
```bash
# Enable debug mode: set server.log_level to "debug" in
# /etc/oidc-auth/broker.yaml, then restart the broker
sudo systemctl restart oidc-auth-broker

# Check detailed logs
sudo journalctl -u oidc-auth-broker -f
```

#### 3. SSH Authentication Issues
```bash
# Check SSH logs
sudo tail -f /var/log/auth.log

# Check PAM configuration
sudo pam-config --verify

# Test PAM module directly
sudo pamtester ssh your-username authenticate
```

#### 4. OIDC Provider Connectivity
```bash
# Test network connectivity
curl -v https://your-oidc-provider.com/.well-known/openid-configuration

# Check DNS resolution
nslookup your-oidc-provider.com

# Check SSL/TLS certificates
openssl s_client -connect your-oidc-provider.com:443
```

### Debug Mode

Enable debug logging in `/etc/oidc-auth/broker.yaml`:

```yaml
server:
  log_level: "debug"

audit:
  enabled: true
  outputs:
    - type: "file"
      path: "/var/log/oidc-auth/audit.log"
```

Add debug to PAM configuration:
```
auth    sufficient  pam_oidc.so debug
```

## Next Steps

### 1. Configure Your OIDC Provider
- Set up user groups and roles
- Configure SSH public key attributes
- Enable device authorization flow
- Set up proper scopes and claims

### 2. Implement Security Policies
- Review and customize authentication policies
- Configure group-based access controls
- Set up time-based access restrictions
- Enable comprehensive audit logging

### 3. Production Deployment
- Review security configurations
- Set up monitoring and alerting
- Implement backup and recovery procedures
- Conduct security testing

### 4. User Management
- Create user onboarding documentation
- Set up user support procedures
- Train users on authentication flow
- Implement user lifecycle management

## Support and Documentation

### Additional Resources
- [Deployment Guide](DEPLOYMENT.md)
- [Configuration Guide](configs/README.md)
- [PAM Configuration Examples](configs/pam/README.md)
- [Troubleshooting Guide](TROUBLESHOOTING.md)

### Getting Help
- Check the [troubleshooting guide](TROUBLESHOOTING.md)
- Review system logs (`/var/log/auth.log`, `/var/log/oidc-auth/`)
- Enable debug mode for detailed logging
- Contact your system administrator

## Security Considerations

### Important Security Notes
1. **Test Thoroughly**: This is alpha software - test extensively before production use
2. **Backup Access**: Always maintain emergency access methods (root console, SSH keys)
3. **Monitor Logs**: Enable comprehensive logging and monitoring
4. **Regular Updates**: Keep the system updated with security patches
5. **Access Controls**: Implement proper group-based access controls

### Emergency Access
If OIDC authentication fails:
1. Access via root console
2. SSH with public key authentication
3. Boot to single-user mode
4. Use emergency admin account

## Feedback and Contributions

This is an alpha release and we welcome feedback:
- Report issues on GitHub
- Suggest improvements
- Contribute configuration examples
- Share deployment experiences

## License

This project is licensed under the MIT License. See LICENSE file for details.

---

**Remember**: This is alpha software intended for testing and evaluation only. Do not use in production without thorough security review and testing.