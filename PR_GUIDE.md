# How to Upstream Detection Rules via GitHub PRs

This is a practical guide for sharing defensive detections without spamming maintainers or leaking private data. No PRs have been opened automatically.

## 1. Pick the right kind of target

| Target type | Examples (verify current CONTRIBUTING/license/activity first) | What to contribute |
|---|---|---|
| Community YARA rule repositories | `Yara-Rules/rules`, `Neo23x0/signature-base`, `elastic/protections-artifacts` | Focused, low-FP YARA rules with metadata, hashes, and short evidence notes |
| Vendor/organization detection repos | Security vendor GitHub orgs that maintain YARA/Suricata detection content | Rules in the repo's exact naming/structure; often requires unit tests or sample hashes |
| Suricata/network detection projects | Repos maintaining Suricata rule sets or hunting rules | Network leads with confidence and FP notes; many rule feeds use their own submission portals rather than GitHub PRs |
| Threat-intel / malware-sharing platforms | abuse.ch (MalwareBazaar/ThreatFox/URLhaus), vendor threat labs, CERT/CSIRT channels | Hashes/IOCs via their official submission forms or security.txt contacts—not as GitHub PRs |
| Your own/community analysis repos | Your repo, team knowledge base | Full report, IOCs, rules, PR/issue template |

**Avoid** opening PRs to random repos or mass-pinging maintainers. A PR should add value to a repo that actually accepts detection content.

## 2. Prepare the contribution

1. Read the target repo's `CONTRIBUTING.md`, `LICENSE`, rule style, and directory layout.
2. Check for existing rules for the same family/hashes so you do not duplicate or conflict.
3. Keep each PR focused: one family or a small group of related rules.
4. **Never attach malware binaries, raw memory dumps, or pcaps** to a PR. Share hashes and high-level behavior only; upload samples only through approved malware-sharing platforms if requested.
5. Mark unverified indicators clearly (e.g., community-supplied mirrors/onion/Telegram entries) and keep personal attribution/PII out of public rules.
6. Use the case's `PR_BODY.md` as the PR/issue description and adjust it to the target repo's template.

## 3. Typical fork-and-PR workflow

### Option A: Web UI

1. Fork the target repository into your GitHub account.
2. Create a branch (for example `add-webrat-doublecheat-detections`).
3. Add the rule file(s) in the directory and format requested by the repo.
4. Run the repo's tests/linters if present.
5. Open a pull request comparing your branch to the upstream default branch; paste/adapt `PR_BODY.md`, link the report, and explain limitations/false-positive risks.

### Option B: GitHub CLI (`gh`)

```bash
# 1. Fork and clone (example target; replace OWNER/REPO)
gh repo fork OWNER/REPO --clone
cd REPO

# 2. Branch
git checkout -b add-webrat-doublecheat-detections

# 3. Copy rules into the required repo path (follow CONTRIBUTING)
# cp /path/to/case/rules/opus_implant.yar <target-dir>/

# 4. Validate locally
python3 -c 'import yara; yara.compile(filepath="<target-dir>/opus_implant.yar")'
# run any repo-specific tests here

# 5. Commit and push to your fork
git add <files>
git commit -m "Add WebRAT/DoubleCheat YARA detection rules"
git push -u origin add-webrat-doublecheat-detections

# 6. Open PR (adjust title/body path)
gh pr create --repo OWNER/REPO \
  --head <your-github-login>:add-webrat-doublecheat-detections \
  --title "Add WebRAT / DoubleCheat detection rules" \
  --body-file /path/to/cases/doublecheat-webrat/PR_BODY.md
```

## 4. Good PR/issue content

Include:
- short summary of the malware/family and why the rule is useful;
- hashes and sanitized network/host indicators;
- rule behavior, matching logic, and false-positive considerations;
- validation performed (`yara` compile/match, synthetic tests, sample matches if allowed);
- limitations and unverified context labeled as such;
- confirmation that no malware binaries/private data are included.

Do **not** include:
- malware samples or raw memory dumps/pcaps;
- private keys/tokens, credentials, operator panel tokens/IDOR details;
- unverified personal attribution claims or PII;
- spammy mass-PR text.

## 5. After opening

- Respond to maintainer review and adjust naming/format/false-positive scope.
- If a repo rejects YARA-only rules, publish in your own repo and open an issue/evidence thread with hashes and report link instead.
- For broader warning/disclosure, submit hashes/IOCs to official threat-intel/CERT channels and security vendors; never send credentials or attacker panel tokens to third parties.

## 6. Suggested first outreach order

1. Keep the case in this private repo for your own notes.
2. Open a small PR/issue to a community YARA repo that accepts new family rules (check current guidelines).
3. If you want network coverage, submit Suricata leads to a repo/feed that accepts hunting rules, or keep them as hunting-only.
4. Submit hashes/IOCs to official malware-sharing/threat-intel platforms if you want defenders to ingest them widely.
