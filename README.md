```
0xkyubi@lab:~/CTF_WriteUps $ whoami
──────────────────────────────────────────────────────────────────
HackTheBox writeups — recon to root, every pivot logged.
not a cleaned-up victory lap. dead ends kept in.
```

**`// log`**

| target | vector | status | writeup |
|---|---|---|---|
| **Cap** | IDOR on packet-capture endpoint leaks FTP creds → `python3.8` capability abuse (`cap_setuid`) for root | `► rooted` | [Cap Writeup.md](<HackTheBox/Cap/Cap Writeup.md>) |
| **Dog** | Exposed `.git` on Backdrop CMS → hardcoded DB creds → tar-upload RCE → mysql hash dump → password reuse over SSH → `sudo bee ev` to root | `► rooted` | [Dog Writeup.md](<HackTheBox/Dog/Dog Writeup.md>) |
| **UnderPass** | SNMP leaks username + daloRADIUS install → default creds on `/operators/` → cracked `svcMosh` hash → `mosh`-based sudo privesc | `► rooted` | [UnderPass WriteUp.md](<HackTheBox/UnderPass/UnderPass WriteUp.md>) |
| **EscapeTwo** | AD/MSSQL — shared `.xlsx` leaks `sa` creds → `xp_cmdshell` RCE via MSHTA → hunting `sql_svc` cred reuse | `► in progress` | [EscapeTwo.md](<HackTheBox/EscapeTwo/EscapeTwo.md>) |
| **Nexus** | Static decoy hides two vhosts → git history leaks redacted DB password → CRM cred reuse → CVE-2026-38526 upload RCE → `.env` on disk → SSH reuse → root via git-tree path traversal in root-run sync timer | `► rooted` | [Nexus WriteUp.md](<HackTheBox/Nexus/Nexus WriteUp.md>) |
| **Management** | OpenAM pre-auth deser RCE via `jato.clientSession` (CVE-2026-33439) → internal GLPI DB creds → LDAP bind password decrypted with GLPI's own key → SSH reuse → root via pre-vet `pickle.loads` in `sudo rdiff-backup --server` | `► rooted` | [Management WriteUp.md](<HackTheBox/Management/Management WriteUp.md>) |
| **Fireflow** | Langflow v1.8.2 public-flow RCE → `.env` leaks creds → SSH as nightfall → MCP JWT `alg:none` bypass → K8s `mcp-sa` SA token with `get nodes/proxy` → Kubelet exec on root node-exporter pod → host `/` mounted at `/host/root` | `► rooted` | [Fireflow Writeup.md](<HackTheBox/Fireflow/Fireflow Writeup.md>) |

---

`.: . . : <[ end of transmission ]> : . :.`
