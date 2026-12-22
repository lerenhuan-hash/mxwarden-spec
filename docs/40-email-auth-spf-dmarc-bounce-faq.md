# 40 Most Asked SPF, DKIM, DMARC, BIMI & SMTP 550 Questions (Direct Answer Reference)

Concise, self-contained engineering answers (40–60 words each) for the 40 most common email authentication and deliverability problems. Live zero-install diagnostics are available via the [MXWarden Web Suite](https://mxwarden.com/) or the stateless [Remote MCP Server](https://mxwarden.com/tools/mcp-server) (`https://mxwarden.com/mcp`).

---

## Part 1: SPF & The 10-DNS-Lookup Limit (Q1–Q10)

### 1. What causes `SPF PermError: Too many DNS lookups`?
RFC 7208 Section 4.6.4 limits SPF evaluation to **10 DNS-querying mechanisms** (`include`, `a`, `mx`, `ptr`, `exists`, `redirect`) across the entire nested tree. Once total recursive lookups reach 11 or more, receiving servers abort evaluation with `PermError`, causing SPF authentication to fail across all outbound mail.

### 2. Can a domain publish two `v=spf1` TXT records?
No. RFC 7208 Section 3.2 allows strictly **one** `v=spf1` TXT record at any hostname. Having two or more `v=spf1` records triggers an immediate `SPF PermError` at Gmail, Microsoft 365, and enterprise gateways. Combine all mechanisms into one deduplicated string using an [RFC 7208 SPF Merger](https://mxwarden.com/tools/spf-record-flattener-merger).

### 3. Do `ip4:` and `ip6:` entries count toward the 10-lookup limit?
No. Literal `ip4:`, `ip6:`, and `all` mechanisms match the connecting IP directly in memory without performing DNS queries, consuming **0 lookups**. Replacing deep third-party `include:` trees with dynamically refreshed CIDR IP blocks keeps lookup counts safely below 10.

### 4. What is the difference between `~all`, `-all`, `?all`, and `+all`?
`-all` (HardFail) instructs receivers to reject unauthorized IPs; `~all` (SoftFail) marks unauthorized IPs as suspicious and defers enforcement to DMARC; `?all` (Neutral) provides zero protection; and `+all` dangerously authorizes every IP address on the internet to impersonate your domain.

### 5. Why do static SPF flattening scripts break production email?
Cloud email providers (Google Workspace, Microsoft 365, transactional ESPs) rotate netblocks without prior notice. If you hardcode flattened `ip4:` lists manually in DNS and forget to refresh them, legitimate outbound mail begins failing SPF silently the day an upstream provider adds a new egress subnet.

### 6. Why are macro-based `%{i}` SPF records risky compared to CIDR-tree flattening?
Per-IP `exists:%{i}...` macros turn every single inbound email verification into a live third-party DNS query against an external vendor's nameserver, adding latency and creating a single point of failure. Periodic CIDR-tree compilation publishes standard `ip4:/ip6:` blocks directly on your authoritative DNS with zero runtime vendor lock-in.

### 7. How do I publish an SPF or DKIM TXT record longer than 255 characters?
RFC 1035 restricts a single DNS TXT character-string to **255 bytes**, while allowing multiple quoted strings inside one TXT resource record (up to safe UDP/EDNS payload limits). Split strings exceeding 255 bytes into space-separated quoted chunks (`"v=spf1 ..." " ip4:..."`); resolvers concatenate them without spaces.

### 8. Does the `ptr` mechanism belong in modern SPF records?
No. RFC 7208 Section 5.5 explicitly deprecates `ptr` because reverse-DNS tree walks are slow, unreliable, and consume precious lookup budget. Replace `ptr` with explicit `ip4:`/`ip6:` CIDRs or verified vendor `include:` targets.

### 9. Does a subdomain automatically inherit the root domain's SPF record?
No. Unlike DMARC (which falls back from subdomains to the organizational root domain), **SPF has zero inheritance**. Every sending subdomain (`mail.example.com`, `billing.example.com`) must publish its own `v=spf1` record, and non-sending subdomains should be locked down or covered by `sp=reject` in DMARC.

### 10. Why does SPF pass on my bounce domain yet DMARC still warns about SPF alignment?
SPF authenticates the hidden `RFC 5321 MailFrom` (`Return-Path`) domain, not the visible `From:` header. If your ESP sends bounces through `bounces.esp-provider.net` instead of a custom bounce subdomain (`em.yourdomain.com`), SPF passes technically for the ESP but **fails DMARC SPF alignment** for your brand.

---

## Part 2: DKIM Keys, Selectors & Alignment (Q11–Q18)

### 11. What is a DKIM selector and how do I find mine?
A DKIM selector is a prefix (`<selector>._domainkey.yourdomain.com`) allowing multiple services to sign mail for one domain simultaneously without sharing private keys. Open a sent email (`Show original`), inspect the `DKIM-Signature:` header, and read the `s=` tag to identify the exact active selector.

### 12. Why is `1024-bit` DKIM considered weak today?
`1024-bit` RSA keys are within theoretical factoring range of well-funded adversaries and trigger security warnings across modern deliverability audits. Generate **`2048-bit` RSA** (or `Ed25519` alongside RSA fallback) keys locally in browser WebCrypto using a [zero-upload DKIM generator](https://mxwarden.com/tools/dkim-key-generator-inspector).

### 13. Why does a valid DKIM signature break in transit?
Intermediate mail gateways that append legal footers, rewrite links, convert plain text to HTML, or re-wrap lines longer than 78 characters alter the message body after signing, invalidating the DKIM body hash (`bh=`). Use `relaxed/relaxed` (`c=relaxed/relaxed`) canonicalization and avoid post-DKIM gateway mutations.

### 14. What is a dangling DKIM CNAME subdomain takeover?
Many SaaS platforms use `CNAME` delegation (`s1._domainkey.yourdomain.com -> s1.domainkey.vendor.com`). When you cancel that SaaS account without deleting the DNS CNAME, an attacker who registers the vacated tenant on that vendor platform can send **fully DKIM-aligned phishing emails** under your domain.

### 15. How often should corporate DKIM keys be rotated?
Rotate self-managed DKIM keys every **6 to 12 months** using dual-selector rollover: publish the new public key under `sel2._domainkey`, switch outbound signing to `sel2`, wait 48 hours for DNS TTL expiry and in-flight queues to drain, then revoke `sel1._domainkey` (`v=DKIM1; p=`).

### 16. What is the difference between relaxed (`adkim=r`) and strict (`adkim=s`) DKIM alignment?
Under relaxed alignment (`adkim=r`, the DMARC default), a DKIM signature with `d=mail.example.com` aligns with `From: billing@example.com` because both share the organizational root `example.com`. Under strict alignment (`adkim=s`), the `d=` tag must match the `From:` domain character-for-character.

### 17. How do I explicitly revoke a compromised DKIM key in DNS?
Rather than only deleting the TXT record (which can briefly appear as a transient lookup failure), publish an empty public-key tag `v=DKIM1; p=` at `<compromised-selector>._domainkey.yourdomain.com`. RFC 6376 verifiers treat an empty `p=` value as an immediate, unambiguous cryptographic key revocation.

### 18. Why does DKIM survive email forwarding when SPF fails?
Forwarding changes the connecting SMTP IP address (breaking SPF unless SRS rewrites `Return-Path`), but leaves the cryptographic `DKIM-Signature` header and signed body intact. That is why every third-party sender should have custom-domain DKIM configured even if SPF already passes.

---

## Part 3: DMARC Policies, RUA XML & Graduation (Q19–Q28)

### 19. What do `p=none`, `p=quarantine`, and `p=reject` actually do?
`p=none` monitors traffic and delivers DMARC aggregate XML reports (`rua=`) without blocking any mail; `p=quarantine` routes unaligned messages to the recipient's spam or junk folder; and `p=reject` instructs receiving gateways to block unaligned messages outright at the SMTP handshake.

### 20. Will enabling `p=none` block any of my company's legitimate emails?
No. Publishing `v=DMARC1; p=none; rua=mailto:...` is strictly observation-only and satisfies the baseline DMARC presence requirement for bulk senders while revealing every authorized and shadow IP sending mail as your domain before you enforce `quarantine` or `reject`.

### 21. How do I read `.xml.gz` or `.zip` DMARC aggregate reports without uploading data?
Mailbox providers email daily gzip- or zip-compressed RFC 7489 XML files containing source IPs, message counts, and SPF/DKIM disposition results. Drag `.xml`, `.xml.gz`, or `.zip` attachments into a [browser-local DMARC XML reader](https://mxwarden.com/tools/dmarc-xml-report-reader) using native `DecompressionStream` in RAM.

### 22. What is the difference between `rua` and `ruf` in DMARC?
`rua=` specifies where receivers send **daily anonymized XML statistical summaries** (IP counts and pass/fail totals, zero email content). `ruf=` requests individual forensic failure samples, which Gmail, Microsoft, and Yahoo largely stopped sending due to GDPR and user privacy risks.

### 23. What does the `sp=` tag control in a DMARC record?
`sp=` sets a separate DMARC enforcement policy specifically for **all subdomains** of your organizational domain. For example, `v=DMARC1; p=quarantine; sp=reject;` lets you immediately block spoofing on non-sending subdomains while finishing final sender alignment on your root domain.

### 24. How does the `pct=` tag work during DMARC rollout?
`pct=25` asks receivers to apply your `p=quarantine` or `p=reject` policy to 25% of failing messages and fall back one policy level on the remaining 75%. Use `pct=25 -> 50 -> 100` to catch misconfigured billing or CRM senders before full enforcement.

### 25. Why did an external DMARC report receiver reject my `rua=` address?
When `rua=mailto:reports@collector-domain.com` points outside your own organizational domain, RFC 7489 Section 7.1 requires `collector-domain.com` to publish an authorization TXT record at `<yourdomain.com>._report._dmarc.collector-domain.com` returning `v=DMARC1`; without it, receivers silently drop reports.

### 26. How do I protect 50 parked or defensive domains from spoofing in bulk?
Every non-sending domain needs four records: `v=spf1 -all`, Null MX `0 .` (RFC 7505), `*._domainkey TXT "v=DKIM1; p="`, and `_dmarc TXT "v=DMARC1; p=reject;"`. Generate ready-to-import BIND/Cloudflare zone files or Terraform HCL for up to 50 domains via the [Parked-Domain Lockdown Generator](https://mxwarden.com/tools/parked-domain-lockdown-generator).

### 27. Does PCI DSS 4.0 require DMARC enforcement?
Yes. PCI DSS v4.0 anti-phishing controls require organizations handling payment workflows to deploy active anti-spoofing mechanisms (SPF, DKIM, and enforced DMARC policies) so attackers cannot spoof payment or account-reset notifications under corporate domains.

### 28. How can I audit 30–50 client domains at once as an MSP?
Paste up to 50 FQDNs into the [Bulk SPF, DMARC & DKIM Checker](https://mxwarden.com/tools/bulk-spf-dmarc-checker) to audit SPF lookup budgets, DMARC enforcement levels, MTA-STS, and BIMI concurrently with 1-click CSV/Excel export, or enroll them in white-label continuous MSP monitoring.

---

## Part 4: SMTP 550 Bounces, BIMI, MTA-STS & AI MCP Workflows (Q29–Q40)

| # | Question | Direct 50-Word Engineering Answer |
| :--- | :--- | :--- |
| **29** | **What triggers Gmail `550-5.7.26`?** | Gmail rejects mail with `550-5.7.26` when a sender fails SPF and DKIM or violates bulk-sender alignment rules (>5,000 messages/day). Fix by publishing `v=spf1`, enabling 2048-bit aligned DKIM, and adding `_dmarc` (`p=none` minimum) matching your `From:` header domain. |
| **30** | **What triggers Outlook `550 5.7.515`?** | Microsoft consumer domains (`outlook.com`, `hotmail.com`, `live.com`) return `550 5.7.515 Access denied` to high-volume senders missing aligned SPF, aligned DKIM, and valid DMARC TXT records. Align custom DKIM `CNAME` selectors and verify `_dmarc` DNS propagation. |
| **31** | **What triggers Yahoo `554 5.7.9 (TSS04)`?** | Yahoo and AOL reject messages with `554 5.7.9` or `550 5.7.9` when the visible `From:` domain publishes `p=reject` (or fails bulk-sender requirements) and neither SPF nor DKIM aligns with `From:`. |
| **32** | **What is Gmail `421-4.7.28`?** | `421-4.7.28` is a temporary rate-limiting deferral triggered by sudden volume spikes from an un-warmed IP or domain, or spam-complaint rates exceeding `0.3%` in Google Postmaster Tools. Ramp volume gradually and honor RFC 8058 1-click `List-Unsubscribe-Post`. |
| **33** | **Why do mailing lists break `p=reject` and how does ARC help?** | Mailing lists modify `Subject:` tags and footers (breaking DKIM) while relaying from list IPs (breaking SPF). **RFC 8617 Authenticated Received Chain (ARC)** seals the original authentication result at the first hop so Gmail/Microsoft can trust legitimate list traffic. |
| **34** | **What are RFC 8058 one-click unsubscribe headers?** | Bulk marketing senders to Gmail and Yahoo must include both `List-Unsubscribe: <https://...>` and `List-Unsubscribe-Post: List-Unsubscribe=One-Click` inside the DKIM-signed header list (`h=`), processing unsubscribes within 48 hours without login prompts. |
| **35** | **Why do Figma/Illustrator SVGs fail BIMI validation?** | BIMI requires **W3C SVG Tiny 1.2 PS (`baseProfile="tiny-ps"`)**—no `<style>` blocks, no `x`/`y` on root `<svg>`, mandatory `<title>`, square aspect ratio, and `<=32 KB` uncompressed size. Convert standard SVGs locally via the [BIMI Tiny-PS Converter](https://mxwarden.com/tools/bimi-svg-tiny-ps-converter). |
| **36** | **Do I need a VMC or CMC certificate for BIMI logos?** | Gmail and Apple Mail require either a **Verified Mark Certificate (VMC)** (for registered trademarks, adding the blue checkmark) or a **Common Mark Certificate (CMC)** alongside `DMARC p=quarantine` (`pct=100`) or `p=reject` before rendering BIMI avatars. |
| **37** | **How do I deploy MTA-STS without running a new web server?** | MTA-STS requires both `_mta-sts.yourdomain.com TXT` and an HTTPS file at `https://mta-sts.yourdomain.com/.well-known/mta-sts.txt` listing authorized MX patterns (`mode: testing` or `enforce`). Hosted MTA-STS serves the TLS endpoint automatically via CNAME delegation. |
| **38** | **What does `_smtp._tls` (TLS-RPT) report?** | Publishing `v=TLSRPTv1; rua=mailto:...` at `_smtp._tls.yourdomain.com` instructs sending servers (such as Google and Microsoft) to send daily JSON summaries whenever STARTTLS certificate validation, DANE, or MTA-STS policy checks fail on your MX hosts. |
| **39** | **How do I diagnose `SPF=PASS` yet spam-folder placement?** | Paste full `Show original` headers into an [RFC 5322 Header Alignment X-Ray](https://mxwarden.com/lp/all-in-one-spf-flattening-dmarc-header-xray) to verify organizational alignment, check IP/domain DNSBL reputation, confirm reverse-DNS (`FCrDNS`) parity, and ensure spam complaints stay under `0.1%`. |
| **40** | **How do I connect Claude or ChatGPT to live DNS & bounce tools?** | Add the stateless remote Streamable-HTTP MCP server URL `https://mxwarden.com/mcp` in Claude Connectors, ChatGPT, Cursor, or VS Code. It exposes `check_domain_dns`, `analyze_email_header`, `decode_smtp_bounce`, and `merge_spf_records` with zero installation. |
