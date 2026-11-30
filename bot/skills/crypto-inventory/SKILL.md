---
name: crypto-inventory
description: Build the Crypto Exposure Inventory for RSA and classical public-key crypto, with migration paths and priorities. Use for scoped crypto audits or Phase 6b.
---

# Crypto Exposure Inventory

Search the workspace with `grep` / `glob` for RSA and classical PKI usage
in code, configs, IaC, CI, and checked-in key material.

## Hunt list

| Area | Patterns / files |
| --- | --- |
| SSH | `ssh-rsa`, `BEGIN RSA PRIVATE KEY`, `authorized_keys`, `known_hosts`, `sshd_config`, deploy keys |
| TLS | cert PEMs, CA bundles, cipher suites with static RSA KEX, TLS < 1.3 |
| Tokens | JWT `RS256`/`RS384`/`RS512`/`PS256`, SAML/OIDC signing, webhook HMAC vs RSA, license/code signing |
| Encryption | RSA-OAEP, PKCS#1 v1.5, PGP/GPG, S/MIME, envelope wrap under RSA |
| Size | RSA keys under 2048 bits |

## Output table

| Location (file:line) | Usage | Algorithm and key size | Forward secrecy | Data lifetime | Recommended migration | Priority |

## Severity rules

- Findings (normal rubric): RSA < 2048, PKCS#1 v1.5 encryption padding,
  static RSA key exchange (no forward secrecy).
- Inventory only (not findings): sound modern RSA. Recommend Ed25519 or
  ECDSA for signatures/SSH; ECDHE or hybrid ML-KEM for key exchange.
  Priority rises with longer data lifetime (harvest-now-decrypt-later).

## Crypto agility notes

Record whether algorithms and key sizes are hardcoded or configurable
and rotatable, and whether the stack already supports a hybrid
post-quantum option (for example X25519MLKEM768).
