---
name: cyber-triage-web-activity
description: Use this skill when an analyst wants to review web activity on a single host in Cyber Triage to identify phishing or data exfiltration. Triggers on phrases like "review web activity", "check browser history", "look for phishing", "check for data exfiltration via web", "what sites did this host visit", or any time the analyst wants to understand a host's network or browser behavior for suspicious activity. This was used as an example in a blog post. It is not intended for production use. 
---

# Cyber Triage: Web Activity Review

Use this workflow to analyze a single host's web activity for signs of a **phishing attack** or **data exfiltration**. The goal is to surface anomalous domains — ones that are rare, recent, or structurally suspicious — rather than cataloging every site visited.

## Step 1: Collect Web Data

Pull two data sources in parallel:

- **Browser artifacts** — `get_host_web_artifacts` (no score filter, to get full history)
- **DNS cache** — `get_host_dns_cache` (no score filter)

The browser history shows where the user *navigated*. The DNS cache shows what the machine *resolved*, including background requests the user never consciously visited. Both matter.

## Step 2: Build a Domain Frequency Table

Extract the registered domain (e.g., `evil.com` from `login.evil.com`) from every URL or hostname in both data sources. Count how many times each domain appears across both sources combined.

Sort into three tiers:

| Tier | Criteria | Interpretation |
|------|----------|----------------|
| **High-frequency** | 10+ hits | Likely routine/expected (Google, Microsoft, CDNs, etc.) |
| **Mid-frequency** | 2–9 hits | Worth a second look |
| **Low-frequency (singleton)** | 1 hit | Primary focus — rare contact is the anomaly signal |

Report the top 10 most-visited domains briefly (just to establish the baseline), then focus analysis on the low-frequency and mid-frequency tiers.

## Step 3: Identify Recent and Novel Domains

From the browser history timestamps, flag domains that:
- Were visited **only recently** (last visited near the time of the incident or the collection date) but have few or no prior appearances
- Were visited **in a short burst** (many requests in a narrow time window) and then stopped

These "one-time" or "burst-then-gone" domains are often the most interesting — phishing lures get clicked once, and exfiltration sessions have a natural start/end.

## Step 4: Flag Suspicious Domains

For each low/mid-frequency domain — especially recent ones — evaluate it against two threat patterns:

### Phishing Indicators
- **Typosquatting**: Domain resembles a trusted brand with slight misspellings or substitutions (e.g., `micros0ft.com`, `paypa1.com`, `arnazon.com`)
- **Brand + noise**: Legitimate brand name combined with unrelated words (`microsoft-update-portal.net`, `apple-id-verify.xyz`)
- **Suspicious TLDs**: `.xyz`, `.top`, `.click`, `.tk`, `.ru`, `.cn` on domains that appear to mimic legitimate services
- **Subdomain abuse**: Long or obfuscated subdomains on otherwise generic domains (`secure.login.account-verify.com`)

### Data Exfiltration Indicators
- **Uncommon cloud/file-sharing services**: Domains associated with paste sites, anonymous file hosts, or unusual cloud storage
- **DNS tunneling patterns**: Very long subdomains (30+ chars) or subdomains that look like encoded data (`aGVsbG8gd29ybGQ.evil.com`)
- **Non-browser port or protocol anomalies**: If active connections show traffic to web-adjacent ports (8080, 8443, 4443) to unusual destinations
- **Volume outliers**: A low-frequency domain that nonetheless received a large number of requests in a short time


## Output Format

End with a structured summary:

**Web Activity Review Summary**
- **Assessment**: Phishing Likely / Exfiltration Likely / Both / Neither / Inconclusive
- **Baseline**: Top visited domains (brief — just to show what's normal for this host)
- **Flagged Domains**: Table with domain, visit count, first/last seen, and reason flagged (phishing / exfiltration / both)
- **Strongest Signal**: The single most suspicious finding and why
- **Analyst Questions**: Anything that requires environment context to resolve (e.g., "Is `fileshare.xyz` an authorized tool in this org?")
- **Recommended Next Steps**: e.g., pull the full URL for a flagged domain, check what process made the DNS request, examine downloaded files
