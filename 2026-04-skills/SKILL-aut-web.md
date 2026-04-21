---
name: autopsy-web-activity
description: Use this skill when an analyst wants to review web activity in an Autopsy case to identify phishing attacks, data exfiltration, or suspicious browsing. Triggers on phrases like "review web activity", "check browser history", "what sites did the user visit", "look for phishing", "check downloads", "web searches", or any time the analyst wants to understand a subject's online behavior from a disk image. This was used as an example in a blog post. It is not intended for production use. 
---

# Autopsy: Web Activity Review

Use this workflow to analyze web activity artifacts from an Autopsy case for signs of **phishing**, **data exfiltration**, or other suspicious browsing. The goal is to surface anomalous domains and behavior — not catalog every page visited.

## Artifact Types and Key Attributes

Before querying, know what each artifact type provides:

| Artifact Type | What It Contains | Key Attributes |
|---|---|---|
| `TSK_WEB_HISTORY` | Pages the user visited | `TSK_URL`, `TSK_DOMAIN`, `TSK_DATETIME_ACCESSED`, `TSK_TITLE`, `TSK_PROG_NAME` |
| `TSK_WEB_DOWNLOAD` | Files downloaded via browser | `TSK_URL`, `TSK_PATH`, `TSK_DATETIME_ACCESSED`, `TSK_PROG_NAME` |
| `TSK_WEB_COOKIE` | Cookies set by visited sites | `TSK_URL`, `TSK_DOMAIN`, `TSK_NAME`, `TSK_VALUE`, `TSK_DATETIME_ACCESSED`, `TSK_PROG_NAME` |
| `TSK_WEB_SEARCH_QUERY` | Search terms entered | `TSK_TEXT` (the query), `TSK_DOMAIN` (search engine), `TSK_DATETIME_ACCESSED` |
| `TSK_WEB_BOOKMARK` | Bookmarked pages | `TSK_URL`, `TSK_TITLE`, `TSK_DATETIME_ACCESSED` |

## Step 1: Collect Web Artifacts

Query all five artifact types — use `query_data_artifacts` with `limit=500` for each. If an investigation has a known time window, add `startDate`/`endDate` to scope results. The `TSK_DOMAIN` attribute is your primary grouping key for frequency analysis.

## Step 2: Build a Domain Frequency Table

Extract the `TSK_DOMAIN` attribute from history and cookie artifacts. Count appearances per domain across both. Sort into tiers:

| Tier | Count | Interpretation |
|------|-------|----------------|
| **High-frequency** | 10+ | Likely routine (Google, Microsoft, CDNs, ad networks) |
| **Mid-frequency** | 2–9 | Worth a second look |
| **Low-frequency** | 1 | Primary focus — rare contact is the anomaly signal |

Briefly report the top 10 most-visited domains to establish the baseline, then focus analysis on the low- and mid-frequency tiers.

## Step 3: Identify Temporally Anomalous Domains

From history timestamps (`TSK_DATETIME_ACCESSED`), flag domains that:
- Appear **only near the incident window** with no prior history
- Were accessed in a **short burst** (many requests in a narrow time window) then stop
- Are visited **only once** and never again

These one-time or burst domains are often the most meaningful — phishing lures get clicked once, and exfiltration sessions have a natural start and end.

## Step 4: Review Downloads

Downloads (`TSK_WEB_DOWNLOAD`) deserve separate attention. For each:
- Note the source URL (`TSK_URL`) and local save path (`TSK_PATH`)
- Flag downloads from suspicious domains, unusual file types (.exe, .zip, .ps1, .vbs from unexpected sources), or files saved to unusual locations (temp dirs, user desktop)
- If a `TSK_PATH` is present, use `query_files` with `pathContains` to check if the file still exists, was deleted, or has a notable hash

## Step 5: Review Search Queries

Search queries (`TSK_WEB_SEARCH_QUERY`) often reveal intent directly. Look for:
- Searches for tools, exploits, or sensitive topics inconsistent with the user's role
- Searches for specific people, organizations, or locations relevant to the investigation
- Searches that predate suspicious activity found elsewhere in the case

## Step 6: Flag Suspicious Domains

For each low/mid-frequency domain — especially from the incident window — evaluate against two threat patterns:

### Phishing Indicators
- **Typosquatting**: Slight misspellings of trusted brands (`micros0ft.com`, `paypa1.com`, `arnazon.com`)
- **Brand + noise**: Legitimate brand name combined with random words (`microsoft-update-portal.net`, `apple-id-verify.xyz`)
- **Suspicious TLDs**: `.xyz`, `.top`, `.click`, `.tk`, `.ru`, `.cn` on domains mimicking legitimate services
- **Lookalike domains**: `java.updater.com`, `adobe-flash-update.net`, `chrome-security-update.com`

### Data Exfiltration Indicators
- **Cloud storage / file sharing**: Unexpected use of Google Drive, Dropbox, Mega, paste sites, or anonymous file hosts — especially if not seen in regular browsing history
- **Unusual upload patterns**: Sites where traffic is typically one-way (uploads vs. reads)
- **Low-frequency external services**: Single visit to an obscure file host or API endpoint

## Output Format

End with a structured summary:

**Web Activity Summary**
- **Assessment**: Phishing Likely / Exfiltration Likely / Both / Neither / Inconclusive
- **Browser(s) Used**: Name and version if available (from `TSK_PROG_NAME`)
- **Activity Window**: Earliest and latest timestamps across all web artifacts
- **Baseline**: Top visited domains (brief — just to establish what's normal for this user)
- **Flagged Domains**: Table with domain, artifact type, visit count, first/last seen, and reason flagged
- **Downloads of Note**: Any downloads warranting follow-up, with source URL and local path
- **Search Queries of Note**: Any searches that reveal suspicious intent
- **Strongest Signal**: The single most suspicious finding and why
- **Analyst Questions**: Anything requiring case context to resolve (e.g., "Is this cloud storage service expected for this user's role?")
- **Recommended Next Steps**: e.g., retrieve a downloaded file's content, check timeline around a suspicious visit, cross-reference a domain against other artifacts
