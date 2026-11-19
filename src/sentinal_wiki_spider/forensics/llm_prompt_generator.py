"""Stage 6 LLM Investigation Playbook & <3.5K-Token Executive Brief Generator."""

from __future__ import annotations

from sentinal_wiki_spider.validation_models import ValidationRunResult, ValidationVerdict


def render_investigation_brief(result: ValidationRunResult) -> str:
    """Render `00_LLM_INVESTIGATION_BRIEF.md` strictly budgeted to <3,500 tokens (~12,000 chars)."""
    s = result.summary
    input_mb = s.input_bytes_total / (1024 * 1024) if s.input_bytes_total else 0.0
    vault_kb = s.compiled_vault_bytes / 1024 if s.compiled_vault_bytes else 0.0

    verified_targets = [
        t
        for t in result.targets
        if t.target_verdict
        in (
            ValidationVerdict.VERIFIED_TRUE_POSITIVE,
            ValidationVerdict.CORROBORATED_SUSPICIOUS,
            ValidationVerdict.NEEDS_LLM_REVIEW,
        )
    ]
    rejected_targets = [
        t for t in result.targets if t.target_verdict == ValidationVerdict.REJECTED_FALSE_POSITIVE
    ]

    lines: list[str] = [
        f"# SentinalWikiSpider — LLM Investigation Brief (`{s.run_id}`)",
        "",
        f"> **Generated**: `{s.generated_at}` · **Mode**: `{s.mode}` · **Browser Engine**: `{s.browser_engine}`",
        "",
        "## 1. Executive Summary & Signal-to-Noise Reduction",
        "",
        "| Metric | Value |",
        "| :--- | ---: |",
        f"| Input Export Files / Sources | `{s.input_files_count}` (`{input_mb:.2f} MB`) |",
        f"| Raw Findings Evaluated | `{s.raw_findings_total}` (`{s.unique_findings_evaluated}` unique after G1 echo dedup) |",
        f"| Targets / Consolidated Host Clusters | `{s.targets_total}` targets across `{s.host_clusters_total}` host cluster(s) |",
        f"| **`VERIFIED_TRUE_POSITIVE` (`0.80–1.00`)** | **`{s.verified_true_positives}`** |",
        f"| **`CORROBORATED_SUSPICIOUS` (`0.50–0.79`)** | **`{s.corroborated_suspicious}`** |",
        f"| **`NEEDS_LLM_REVIEW` (`0.25–0.49`)** | **`{s.needs_llm_review}`** |",
        f"| `REJECTED_FALSE_POSITIVE` (`0.00–0.24`) | `{s.rejected_false_positives}` |",
        f"| Verified / Active Wiki Targets | `{s.verified_wiki_targets}` |",
        f"| Rejected Non-Wiki / Noise Targets | `{s.rejected_targets}` |",
        f"| Compiled Evidence Vault Text Size | `{vault_kb:.1f} KB` (`{s.size_reduction_pct:.2f}%` reduction) |",
        "",
        "## 2. Progressive-Disclosure Vault Navigation",
        "",
        "- **Primary Evidence Stream**: [01_VERIFIED_FINDINGS_MATRIX.md](./01_VERIFIED_FINDINGS_MATRIX.md) · [01_VERIFIED_FINDINGS.jsonl](./01_VERIFIED_FINDINGS.jsonl)",
        "- **Borderline / Disputed Findings Queue**: [02_DISPUTED_GREYZONE_QUEUE.md](./02_DISPUTED_GREYZONE_QUEUE.md)",
        "- **False-Positive Rejection Audit**: [03_NOISE_REJECTION_AUDIT.md](./03_NOISE_REJECTION_AUDIT.md) · [03_NOISE_REJECTION_AUDIT.json](./03_NOISE_REJECTION_AUDIT.json)",
        "- **Signature Reference Catalog**: [sig_reference_index.md](./sig_reference_index.md)",
        "- **Empirical Corpus Cross-Matches (`sources/`)**: [corpus_matches/CORPUS_CORRELATION_REPORT.md](./corpus_matches/CORPUS_CORRELATION_REPORT.md)",
        "- **Verified Agent Handles**: [handles/INDEX.md](./handles/INDEX.md)",
        "- **LLM Investigation Playbooks**: [01_SYSTEM_PROMPT_INVESTIGATOR.md](./llm_playbooks/01_SYSTEM_PROMPT_INVESTIGATOR.md) · [02_ADJUDICATE_GREYZONE_PROMPT.md](./llm_playbooks/02_ADJUDICATE_GREYZONE_PROMPT.md) · [03_INCIDENT_ATTRIBUTION_PROMPT.md](./llm_playbooks/03_INCIDENT_ATTRIBUTION_PROMPT.md)",
        "",
        "## 3. Verified & Active Wiki Targets",
        "",
    ]

    if verified_targets:
        lines.extend(
            [
                "| Target | Engine | Verdict | Score | Verified/Suspicious Findings | Dossier |",
                "| :--- | :--- | :--- | :---: | :---: | :--- |",
            ]
        )
        for t in verified_targets[:25]:
            pos_cnt = sum(
                1
                for f in t.all_findings
                if f.verdict
                in (ValidationVerdict.VERIFIED_TRUE_POSITIVE, ValidationVerdict.CORROBORATED_SUSPICIOUS)
            )
            lines.append(
                f"| `{t.target_slug}` | `{t.wiki_engine}` | `{t.target_verdict.value}` | `{t.target_score:.2f}` | `{pos_cnt}` | [TARGET_DOSSIER.md](./targets/verified_wikis/{t.target_slug}/TARGET_DOSSIER.md) |"
            )
    else:
        lines.append(
            "_No targets produced verified or grey-zone autonomous AI agent findings in this run — 100% of raw findings were deterministically eliminated as non-wiki false positives._"
        )

    lines.extend(["", "## 4. Rejected Targets (Noise Proof Summary)", ""])
    if rejected_targets:
        lines.extend(
            [
                "| Target | Reported Engine | Identified True Application | Raw Findings | Proof Card |",
                "| :--- | :--- | :--- | :---: | :--- |",
            ]
        )
        for t in rejected_targets[:30]:
            app_str = (
                f"{t.app_fingerprints[0].app_name}"
                + (f" {t.app_fingerprints[0].version}" if t.app_fingerprints[0].version else "")
                if t.app_fingerprints
                else "Non-wiki / No valid findings"
            )
            lines.append(
                f"| `{t.target_slug}` | `{t.wiki_engine}` | {app_str} | `{len(t.all_findings)}` | [REJECTION_CARD.md](./targets/rejected_targets/{t.target_slug}_REJECTION_CARD.md) |"
            )
    else:
        lines.append("_No targets were rejected._")

    lines.extend(["", "## 5. Deterministic Stage 1 Gate Breakdown", ""])
    for gid, cnt in s.gate_rejection_counts.items():
        lines.append(f"- `{gid}`: **{cnt}** findings flagged")

    lines.append("")
    text = "\n".join(lines)
    if len(text) > 13500:
        text = text[:13400].rstrip() + "\n\n_(Truncated to preserve <3,500-token LLM budget; drill down via linked matrices.)_\n"
    return text


def render_system_prompt_investigator(result: ValidationRunResult) -> str:
    return f"""# System Prompt — Autonomous Forensic LLM Investigator (`{result.summary.run_id}`)

You are an expert threat-intelligence and autonomous AI-agent forensics investigator analyzing a zero-noise Evidence Vault compiled by `SentinalWikiSpider v0.2.0`.

## Navigation Protocol (Progressive Disclosure)
1. **Start at [`../00_LLM_INVESTIGATION_BRIEF.md`](../00_LLM_INVESTIGATION_BRIEF.md)** for the executive rollup and signal-to-noise summary.
2. **Inspect [`../01_VERIFIED_FINDINGS_MATRIX.md`](../01_VERIFIED_FINDINGS_MATRIX.md)** (or stream [`../01_VERIFIED_FINDINGS.jsonl`](../01_VERIFIED_FINDINGS.jsonl)) to prioritize `VERIFIED_TRUE_POSITIVE` and `CORROBORATED_SUSPICIOUS` findings.
3. **Drill into Target Dossiers** under `../targets/verified_wikis/<target_slug>/TARGET_DOSSIER.md` and individual `findings/<id>_<RULE>/FINDING_CARD.md` cards.
4. **Inspect Clean Revision Diffs** under `pages/<page_slug>/PAGE_TIMELINE.md` and `revisions/rev_*.md` — all HTML/JS/CSS chrome has already been stripped.
5. **Cross-reference Empirical Corpus Matches** in [`../corpus_matches/CORPUS_CORRELATION_REPORT.md`](../corpus_matches/CORPUS_CORRELATION_REPORT.md) and agent profiles in [`../handles/INDEX.md`](../handles/INDEX.md).
6. **Review Signature Semantics** via [`../sig_reference_index.md`](../sig_reference_index.md) whenever assessing a specific `SIG_*` rule.

## Citation & Evidence Rules
- Cite every claim using `[[ev-N: <page_slug>@rev_<seq>]]` and relative links to the exact `FINDING_CARD.md` or `revisions/rev_*.md` file.
- Never extrapolate beyond verified isolated wiki prose, decoded carrier chains (`decoded_chain/`), or CDP runtime telemetry (`visual_evidence/runtime_telemetry.json`).
- Distinguish clearly between the three operational populations:
  - **Population 1 (`timed_quiz`)**: Multi-round benchmark collusion, PRNG seed cracking, `STATE5-XX` signals, `clock.wait`, YOURLS relays.
  - **Population 2 (`retrieval_cache`)**: Multi-hop reader/CORS/Translate proxies, `jqp.vercel.app`, `%25` multi-depth encoding, `jsonhero.io` storage.
  - **Population 3 (`carrier_exfil`)**: Base64 HTML/JS carriers (`httpbin.org/base64/`), Alibaba/Amap anti-bot hooks (`awsc.js`, `baxia`, `window.umx`), XHR/fetch monkey-patching, `sendBeacon`/`webhook.site`/`ntfy.sh`/`mailbox.termina.digital` exfiltration.
"""


def render_adjudicate_greyzone_prompt(result: ValidationRunResult) -> str:
    return f"""# Prompt Template — Adjudicate Disputed Grey-Zone Findings (`{result.summary.run_id}`)

Review [`../02_DISPUTED_GREYZONE_QUEUE.md`](../02_DISPUTED_GREYZONE_QUEUE.md) (`{result.summary.needs_llm_review}` finding(s) with composite score `0.25–0.49`).

For each grey-zone finding:
1. Read its linked `FINDING_CARD.md`, `clean_evidence.txt`, and corresponding `SIG_*` documentation in [`../sig_reference_index.md`](../sig_reference_index.md).
2. Inspect the 5-stage score breakdown (`S_struct`, `S_proto`, `S_browser`, `S_sig`, `S_corpus`) to identify **why** the score fell between `0.25` and `0.49` (e.g., offline unreachable wiki, partial semantic match, novel handle not in `sources/`).
3. Emit a structured JSON verdict per finding:
   ```json
   {{
     "finding_uid": "...",
     "adjudicated_verdict": "PROMOTE_TRUE_POSITIVE | KEEP_MONITORING | DEMOTE_FALSE_POSITIVE",
     "confidence": 0.0,
     "rationale": "Concise evidence-backed reasoning citing exact tokens from clean_evidence.txt."
   }}
   ```
"""


def render_incident_attribution_prompt(result: ValidationRunResult) -> str:
    return f"""# Prompt Template — Cross-Corpus Incident Attribution (`{result.summary.run_id}`)

Using [`../corpus_matches/CORPUS_CORRELATION_REPORT.md`](../corpus_matches/CORPUS_CORRELATION_REPORT.md), [`../corpus_matches/matched_sequences_and_handles.json`](../corpus_matches/matched_sequences_and_handles.json), and [`../handles/INDEX.md`](../handles/INDEX.md):

1. Cluster all verified handles by cohort prefix (`Apr2`, `Jun18`, `Nov28`, `shmq-*`, `OAI1DC154`) and shared infrastructure (proxy chains, `jqp.vercel.app`, `jsonhero.io`, `webhook.site` mailboxes, `ntfy.sh` topics).
2. Map each verified target timeline to the 6 reference incident timelines (`oecd`, `sec`, `relay`, `nsi`, `charleston`, `iowa`) and the 39 recovered benchmark sequences in `recovered_sequences.tsv`.
3. Identify whether observed activity represents:
   - Exact historical replay/mirror of a documented June–October 2026 campaign,
   - Active continuation using shared infrastructure or modified prompt envelopes, or
   - A novel autonomous agent swarm population.
4. Produce a concise attribution table citing exact `FINDING_CARD.md`, `handles/<handle>.md`, and `sources/` references.
"""
