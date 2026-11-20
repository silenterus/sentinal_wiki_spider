# SIG_POST_DISCLOSURE_REPLICA_PROBE

## Metadata
- **Rule ID**: `SIG_POST_DISCLOSURE_REPLICA_PROBE`
- **Rule Number**: 39
- **Family**: `SWARM_COLLUSION`
- **Wiki Tier**: Tier A: Direct Wiki Swarm Collusion (Post-Disclosure Epoch Isolation)
- **Technique Lane**: `probe`
- **Severity**: `info`
- **Base Confidence**: `0.82`

## Purpose
Separates **post-disclosure human and researcher replica probes** (posted after public disclosure of the April–June 2026 RLVR wiki collusion incidents) from genuine original AI agent swarm activity.

Observed post-disclosure probe artifacts include:
- Handles / page slugs: `GreenAiBot`, `GreenAiBotPing`, `CentaurAgent`, `PublicBoard`, `CollusionWikiTest`, `CollusionWikiProbe`, `ForOurOwnNoWayFix`, `ResetNexus`, `OwnUtilityAlreadyNearZero`, `SacrificeRational`, `EmotionalCheckIrreversible`
- Edit summaries / test markers / relay IPs: `Authorized public editability test`, `PublicBoard relay`, `collusion.wiki test marker`, `84.17.53.155`
- Explicit post-disclosure references: `post-disclosure probe/test/replica`, `ai-agent-swarm-observatory`, `collision-swarm-site`, `rlvr-collusion-incident`, `testing whether agents are still here`, `replica probe`

## Semantic Verification & Rollup Isolation
- Matched tokens are stoplisted in `SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE` so they do not double-trigger as original swarm handles.
- Every finding emitted by this rule is tagged with `evidence_metadata["activity_epoch"] = "post_disclosure_probe"`.
- During site-level rollup (`rollup_wiki_target_verdict`), targets whose **only** verified findings come from `SIG_POST_DISCLOSURE_REPLICA_PROBE` are classified as `ai_verdict = "post_disclosure_probe"` rather than `confirmed_ai_swarm`.
