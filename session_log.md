# Session log and Codex onboarding

Last updated: 2026-12-12, Asia/Tehran.

## Start here in a new chat

Suggested opening prompt:

> Read `session_log.md` at the repository root, then inspect the current Git status and the paper files it identifies. Summarize the current manuscript, the professor's feedback, completed changes, and unresolved research questions before starting my next request. Preserve the agreed wording and limit edits to the scope I request. Distinguish professor feedback from my preferences and earlier assistant assessments.

This is a handoff record of the available conversations and checked repository artifacts, covering the original chat **Clarify hybrid meaning in abstract** and the continuation in this chat. It is not a claim to recover every conversation ever held about the thesis. The original chat was reread through the chat tool; its retrieved history had no further pages. All 31 comments in the preserved professor review have a dedicated entry below. Later feedback and decisions are recorded separately so their authorship is clear.

Current work: an English research article derived from Mohammadreza Parsania's Persian master's thesis, supervised/coauthored by Hamid Mala, University of Isfahan. The current focus is the English article, not the Persian thesis abstract.

## Current snapshot

- Repository: `D:/Github/Master-Hybrid-MLS`.
- Manuscript title: **Adaptive Arity and Tree Migration in Hybrid TreeKEM**.
- Authors: **Mohammadreza Parsania and Hamid Mala**. The professor requested removal of the honorific `Dr` from the author line.
- Latest existing commit when this log was started: `0a406e1` — `docs: clarify MLS epoch definition using RFC 9420`.
- The November 5 round is in commit ca494c1. The November 9 round and Ver3 are in commit cb05abb. Commits 4cdfe7d and 15cddac record the Ver4 text and math typography revisions. Commit 2dd6f22 records the November 13 Ver5 edits. Commit 8bab457 records the November 18 Section 2 overview in Ver5. Commit 0f493c8 records the November 26 Ver6 review. The November 28 review commit records the notation table and answers to the seven follow-up questions.
- The current Word, Markdown, and clean PDF reflect Ver7. The clean PDF and Ver7 each have 15 pages.
- Ver1 through Ver6 are prior review copies. ParsaniaPaper-Ver7.pdf highlights changes relative to the committed Ver6 baseline (fc984c9). The current review PDF incorporates the five photos, the structural revision of Sections 3 and 4, and the conversion of Algorithm 1 to pseudocode. It has 273 yellow annotations on pages 4–11. The 11 bibliography links retain their destinations.
- The Ver7 review is in progress. The first five photos and the professor’s subsequent requests for a structural revision of Sections 3 and 4 and a pseudocode presentation of Algorithm 1 have been addressed. The user will send further photos and comments as the round continues.

## Files and source hierarchy

Paths below are relative to the repository root unless explicitly absolute.

| Path | Purpose and handling |
| --- | --- |
| `paper/paper.docx` | Current editable manuscript; preserve formatting, equations, tables, fields, and references. |
| `paper/paper.pdf` | Current clean PDF corresponding to Word. |
| `paper/ParsaniaPaper-Ver1.pdf` | FROZEN prior-round comparison, restored byte-for-byte to commit 0a406e1 after the user corrected the output version. Do not modify for new feedback. This is distinct from the untouched professor review in reviews/. |
| `paper/ParsaniaPaper-Ver2.pdf` | Frozen second-round review copy. Use it as the text baseline for Ver3. |
| `paper/ParsaniaPaper-Ver3.pdf` | Frozen November 9 review copy and text baseline for Ver4. |
| `paper/ParsaniaPaper-Ver4.pdf` | Frozen text and typography baseline for Ver5. |
| `paper/ParsaniaPaper-Ver5.pdf` | Frozen baseline for Ver6. |
| `paper/ParsaniaPaper-Ver6.pdf` | Frozen baseline for Ver7. Its own yellow highlights compare Ver6 with Ver5. |
| `paper/ParsaniaPaper-Ver7.pdf` | Current review copy. Accumulate this round’s edits against Ver6 and show each before/after in chat. |
| `paper/reviews/ParsaniaPaper-Ver1.pdf` | Preserved original professor-annotated review. Read this to see original annotations and their highlighted anchors. Do not overwrite it with revised output. |
| `paper/publication_work/paper.md` | Synchronized manuscript text/source with custom directives such as `@title`, `@eq`, `@table`, and `@ref`. Keep it aligned with Word. |
| `paper/publication_work/build_documents.py` | Existing DOCX/figure builder. Its main entry point builds BOTH paper and research audit and regenerates the figure. Do not run it blindly for a sentence edit. |
| `paper/publication_work/render_word.ps1` | Existing Word export helper; also processes both paper and audit. Inspect before reuse. |
| `paper/publication_work/review_revision_2026-10-26/comment_resolution.json` | Structured source for the 31 original professor comments and the initial recorded resolutions. |
| `paper/publication_work/review_revision_2026-10-26/comment_resolution.md` | Readable original resolution record. Some descriptions were superseded later; see this log. |
| `paper/publication_work/review_revision_2026-10-26/revision_checks.json` | Initial broad revision checks, including 14 preserved equations and 3 tables. Historical snapshot, not current PDF metadata. |
| `paper/publication_work/review_revision_2026-10-26/latest_changes.json` | The five later changes made on October 26. Does not include the later October 30 epoch correction. |
| `paper/publication_work/review_revision_2026-10-26/highlight_checks.json` | Historical highlight-generation checks; do not assume its count is current. |
| `paper/publication_work/security_revision_2026-10-16/` | Earlier security-source records and backups; inspect these before revisiting the mKEM/combiner analysis. |
| `paper/publication_work/abstract_revision_2026-10-16/` | Original abstract-definition revision backup and checks. |
| `paper/publication_work/qa/` | Earlier generated QA artifacts. May be stale; current top-level paper outputs take precedence. |
| `paper/research_audit.docx` and `paper/publication_work/research_audit.md` | Separate earlier audit material; not a substitute for checking the current article. |
| `implementation/old/` | Older implementation. |
| `implementation/new/` | Newer implementation moved out of the former `ترم 4` tree. Its existence does not establish experimental results for the paper. |
| `پایان نامه/` | Persian thesis and supporting material preserved after cleanup. |
| `Proposal/` | Preserved proposal folder; root-level proposal Word/PDF files also remain. |
| `AGENT.md`, `STUDY-AGENT.md`, `STUDY-PLAN.md` | Earlier project/study notes. They contain simplified/older security claims; treat them as historical context and verify against the current manuscript and primary sources. |

There is also an older implementation-specific archive log at `implementation/new/archive/SESSION-LOG-2026-07.md`. This new root-level log is the handoff for the article revision conversations; it does not replace that archive.

## User preferences and editing constraints

1. Use simple, precise, coherent academic English. Explain unfamiliar terms before using them. Avoid invented terminology, compressed phrases, and vague claims.
2. Follow the professor's concrete feedback. Attribute it accurately; user questions and assistant concerns are not additional professor comments.
3. When the user says to change only a section or definition, make that exact change and verify the rest of the manuscript text remains identical.
4. Update the current Word, clean PDF, `paper/ParsaniaPaper-Ver2.pdf`, and matching Markdown source together when manuscript edits require them. Keep `paper/ParsaniaPaper-Ver1.pdf` frozen. Highlight only changes since that prior review version in Ver2.
5. In the comparison PDF, retain yellow highlights but **do not add comment text, deletion notes, popups, or explanations such as “Added or revised wording compared with the professor-reviewed version.”** Internal resolution logs are fine.
6. Preserve the untouched professor review in `paper/reviews`.
7. Explain the scope before expanding local edits into terminology changes elsewhere. The user specifically questioned why later pages were highlighted when the professor commented only on the first two pages.
8. The user has not requested removal of those earlier later-page edits or highlights. They remain; do not silently revert them or reinterpret their presence as professor approval.
9. Keep scientific claims conditional where evidence is conditional. Do not convert component-cost calculations into measured total-bandwidth claims, or primitive security results into a proof of the whole migration protocol.
10. Commit when asked, using a descriptive message. Prior commit requests were completed; they are not standing authorization to commit every later change or push remotely.
11. Maintain this log when new feedback, decisions, completed work, or limitations materially change the handoff. Clearly label historical/superseded entries.
12. New November 5 instruction: show every manuscript change directly in chat with the exact before and after wording. Do not rely on PDF highlights as the only explanation.
13. In manuscript citations, give reference numbers only (for example `[1]` or `[9, 12]`). Omit section, subsection, table, theorem, and similar locators from the cited source. Internal source-verification notes may retain precise locators.

## Chronology of completed work

### October 16: clarify hybrid in the English abstract

The professor said:

> در شروع ابسترکت اول یه جمله در مورد مفهوم هایبرید بودن و اهمبتش بگین. چون هایبرید به تنهایی معنی ترکیب طرحهای کوانتومی و پساکوانتومی یا ترکیبهای دیگر رو هم میده.

The user clarified that this concerns the **English article Abstract**. An opening sentence was added defining hybrid key establishment as combining classical and post-quantum mechanisms to reduce reliance on either alone. Word, Markdown, and PDF were synchronized. The historical abstract had 224 words, and that historical PDF had 11 pages. Those counts are not the current manuscript counts.

An earlier security-revision record, already present in the repository, records examination of a supplied six-page proof, Definition 8, Theorems 4 and 5, Appendix B.3, X-Wing Definition 7/Section 6, and the NIST mKEM overview Sections 2.3/3.1. Its primary-source link is `https://cryptojedi.org/papers/mkem-20220812.pdf`. It records that implementation material was not added to the paper. This record is background evidence of previous checking; no complete protocol proof was established by it.

### October 26: inspect the professor's first review

The professor's original `ParsaniaPaper-Ver1.pdf` was initially read from Downloads. The assistant found 31 comments: 29 on original page 1 and 2 on original page 2, in Persian and English, and confirmed they could be read and associated with highlighted passages. The preserved repository copy is now in `paper/reviews/`.

The professor's general message was:

> سلام. کامنتهای زیادی روی بخش abstract و introduction گذاشته ام. مطالب خیلی پراکنده و غیردقیق هستند. باید ساده و دقیق و منسجم بیان شوند. کامنتهای روی فایل رو به دقت بخونین و اعمال کنید.

Meaning: the abstract/introduction were scattered and imprecise and needed simple, precise, coherent presentation. Every original annotation is recorded later in this file.

### October 26: repository cleanup before article editing

At the user's request:

- Removed dated folders `1404-11-12`, `1404-11-14`, `1404-11-16`.
- Organized implementations as `implementation/old` and `implementation/new`.
- Moved material out of `ترم 4` to the root and removed the old wrapper folder.
- Moved article material into root-level `paper/`; preserved the professor review in `paper/reviews/`.
- Preserved `Proposal` and thesis supporting files.
- Removed 27 `Thesis-before-*.docx` backups and the requested obsolete Pseudocode/Questions/template/MLS documents/Flashcards/notes/old session-log material. The user explicitly clarified: **keep thesis supporting files; remove only Thesis-before backups**, rather than deleting all thesis support material.
- Earlier completion reported 946 retained files verified by checksum and about 396 MB removed. These are historical operation results, not newly recounted inventories.
- A Windows lock on the old directory was attributed in that session to helper processes using the removed thesis directory as their working directory; helpers were released and paths adjusted.
- Cleanup commit: `48174fc` — `chore: reorganize repository and remove obsolete thesis backups`.

The user's current explicit request authorizes recreating this root-level `session_log.md`, superseding the earlier removal of obsolete log material.

### October 26: apply the 31 review comments

Rewrote the abstract and introduction, introduced definitions, added **Our Contribution** and **Paper Organisation**, replaced unclear coined wording, and updated related terminology elsewhere for consistency. The revision preserved all 14 equations, 3 numerical tables, and reference entries, according to its recorded checks. The then-new abstract had 215 words and the PDF had 12 pages.

The title temporarily became **Adaptive Arity and Gradual Tree Migration in Hybrid TreeKEM**; this was superseded by the user's subsequent instruction to remove “Gradual.”

The initial comparison copy included yellow highlights plus explanations/deletion notes. The user explicitly rejected the comments. The assistant removed comment text and deletion notes and retained highlights only. The initial historical comparison count was 126 highlights; later edits changed the count.

### October 26: the original chat stalled and this chat continued it

The user showed a screenshot with “Thinking” and “You stopped after 0s.” The assistant inspected **Clarify hybrid meaning in abstract**, found interrupted attempts followed by an in-progress turn with no recorded response/error, and later saw it idle with the attempts interrupted. The precise cause was **not diagnosed**. Do not state that chat age, context length, a removed working directory, or any particular connection failure was proven to be the cause.

The assistant read all available turns of that chat and continued here. Original chat ID: `01a145da-642f-7251-af10-44c4bed5bd7b`. Its recorded working directory was the obsolete `D:/Github/Master-Hybrid-MLS/ترم 4/پایان نامه`; current work belongs at the root repository and `paper/` paths above.

### October 26: five additional requested corrections

These came from the user's next editing request. Only the title removal was explicitly attributed there to the professor; do not attribute every item to him automatically.

1. **Title:** remove “Gradual,” leaving **Adaptive Arity and Tree Migration in Hybrid TreeKEM**.
2. **Reduction wording:** replace ambiguous “..., or 44.9%” with **“... by 44.9%, from 12,672 to 6,976 bytes.”**
3. **Eleven updates:** explain the transition cost and later savings in language the author can understand. The abstract now states that for 1,024 members the first four-ary update encrypts separately for the other 1,023 members and costs more than a binary-tree update; eleven subsequent updates offset that excess **assuming each immediately achieves the fully populated four-ary cost**. The matching contribution sentence was clarified too.
4. **Repetition:** remove the introduction paragraph beginning **“Long-term confidentiality also requires attention to quantum attacks on classical public-key mechanisms.”** The user judged the abstract definition sufficient. This supersedes the part of original comment 13's resolution that described a separate quantum/hybrid paragraph.
5. **MLS explanation and references:** verify `[1, Sections 7.5 and 12.4]`, introduce Commit/committer/epoch, explain fresh path randomness and its connection to PCS, and retain necessary qualifications.

RFC 9420 Sections 7.5 and 12.4 were checked and are valid references. Sections 3, 7.4–7.6, and 16.6 were used for more precise explanations. Fresh randomness supports recovery only under suitable conditions, including that the attacker cannot continue obtaining relevant current state or recover the fresh secret through a compromised delivery route.

The abstract became 233 words after these changes. Word/PDF output remained 12 pages. The clean and highlighted PDFs were checked to have identical text. The professor's original remained unchanged. Commit: `1861c1e` — `docs: revise manuscript after professor review`.

### October 27: separate repository cleanup visible in Git

Commit `d8e7f8f` — `feat: delete unnecessary files` — removed root-level `questions.docx`, `~$estions.docx`, and `~WRL0104.tmp`. This is verified repository history; this log does not attribute its execution to an action in this continuation chat.

### October 30: professor approved Commit wording but rejected epoch wording

The user sent the professor a screenshot of the explanatory paragraph. The professor replied:

> تعریف commit خوب شده. اما تعریف epoch خوب نیست

Meaning: the Commit definition has improved, but the epoch definition is not good.

The old definition was:

> An epoch is a numbered stage of the group's shared cryptographic state, with its own membership and message-protection keys.

The assistant checked RFC 9420 Sections 2, 3, 12, and 9.1. Key findings: an epoch denotes a group state; a new epoch need not change the member set; message keys can evolve within an epoch. The user approved replacing **only the epoch definition**. The existing Commit sentence was left as approved by the professor.

Current agreed sentence, including its citation:

> In MLS, an epoch is a group state in which a fixed set of authenticated members share an epoch secret used to derive keys for protecting their messages [1, Sections 2 and 3].

The following sentence remains:

> A member called the committer sends an authenticated control message, called a Commit, to start the next epoch.

Verification: exactly one sentence in one paragraph changed; only `word/document.xml` changed inside the DOCX package; Markdown had one changed line; clean PDF pages 2–12 rendered pixel-identically to the preceding version. Both PDFs remained 12 pages. Later-page highlight rectangles were preserved. Current comparison count: 187 highlights, no comment text. Commit: `0a406e1` — `docs: clarify MLS epoch definition using RFC 9420`.

### October 30: the user questioned highlights on uncommented pages

The user asked why other pages were highlighted when the professor had not commented on them. The assistant explained that the earlier revision had propagated consistency edits through the body (for example replacing “TreeCover,” “healthy” labels, and thesis-centric wording) and highlighted all differences against the original review, not only passages anchored to professor comments. The assistant acknowledged that this broader scope should have been explicit.

No rollback or removal of later-page highlights was requested or performed. For the epoch-only change, all other manuscript text and later-page highlights were preserved. Future agents should not equate a highlight with a professor comment and should not broaden narrowly requested edits without explaining the scope.

### October 30: “four-ary” versus “four arity”

This was the user's terminology question, not a professor correction. The explanation was:

- **a four-ary tree** is the conventional adjective form;
- **a tree with arity four** is also grammatical;
- **four arity tree** is not standard wording;
- **a tree with up to four children per node** is a plainer explanatory alternative.

No terminology change was requested or applied.

### October 30: candid discussion of publication value

The user expressed worry about whether the research deserved a paper, while the professor encouraged publication. The assistant reread the current manuscript and inspected the closest cited work. Its assessment was: a worthwhile research direction with a plausible contribution, but the draft does not yet demonstrate the migration contribution convincingly enough. This is the assistant's developmental assessment, **not professor feedback, a peer-review decision, or an acceptance prediction**.

Potential contribution: changing tree arity without paying all rebuilding costs immediately, with explicit accounting for temporary use of old keys and its security tradeoffs. Higher-arity TreeKEM, mKEM savings, and tree-degree optimization already exist in prior work. Originality of this particular migration design has not been established by an exhaustive literature review.

## Scientific boundaries and unfinished research work

These are important context for future writing. They are not permission to rewrite the paper or invent experiments.

1. **The 44.9% figure is a model result.** It compares selected public-key/encapsulation components of idealized mature trees at 129 members. It is not a measured reduction in complete protocol traffic and does not by itself evaluate the migration mechanism.
2. **The eleven-update result is conditional.** Initial extra cost: `89,360 - 15,840 = 73,520` bytes. Assumed later saving: `15,840 - 8,720 = 7,120` bytes per update. Ten updates save 71,200 bytes; eleven save 78,320 bytes. This explains the ceiling result but assumes immediate mature-tree follow-up costs. It does not measure actual sparse-tree migration.
3. **No complete composed-protocol proof has been supplied.** KEM/combiner security and standard TreeKEM proofs do not automatically prove the proposed migration construction secure.
4. **Retained old keys matter to group-wide recovery.** A copied old key may continue revealing a new path secret, allowing derivation upward to the new root contribution when the attacker also has relevant preceding state. A cost threshold does not establish cryptographic recovery.
5. **Specification details remain open.** Canonical encodings, exact KDF choices, nonce handling, authenticated transition state, joins/removals, recipient eligibility, and retirement need precise treatment matched to the intended security model. Classical authentication must not be described as full protection against active quantum attackers without a corresponding signature treatment.
6. **mKyber is not simply standardized ML-KEM under another name.** The manuscript's analytical sizes use the cited mKyber parameter set (768-byte public key, 704-byte common component, 48-byte recipient component), plus 32-byte classical keys/encapsulations. Check the actual primitive/profile and theorems when revising claims. The distinction between standard and adaptive-corruption multi-user security must be retained.
7. **The thresholds are illustrative.** Degree/window examples and retirement thresholds have not been empirically optimized. Do not present them as proven optimal settings.
8. **Existence of implementation folders is not experimental evidence.** No new implementation validation, benchmark, simulation, or end-to-end migration study was performed in this chat.
9. **Suggested next scientific work:** evaluate cumulative communication across a full migration with sparse nodes, updates, joins/removals, and retirement. Compare identical operation sequences under fixed binary, immediate rebuilding, and the proposed mechanism; consider other degrees where relevant. A rigorous analytical treatment is also possible. Report both favorable and unfavorable regimes and match security claims to explicit rules/assumptions.
10. **Publication status:** no target venue, submission, formal peer-review outcome, or publication acceptance is recorded. Better prose alone does not close the methodological gaps.

## Sources previously consulted and citation status

- RFC 9420: <https://www.rfc-editor.org/rfc/rfc9420.html>. In-paper reference `[1]`.
  - Section 2: formal terminology, including epoch.
  - Section 3: group/epoch overview and shared epoch secrets.
  - Sections 7.4–7.6: new path randomness, secret derivation/distribution, UpdatePath.
  - Section 12, especially 12.4: epoch transitions and Commit messages.
  - Section 9.1: per-sender message-key evolution within an epoch.
  - Section 16.6: FS/PCS conditions and member updates.
- Alwen et al., *How Multi-Recipient KEMs can help the Deployment of Post-Quantum Cryptography*: <https://csrc.nist.gov/csrc/media/Events/2024/fifth-pqc-standardization-conference/documents/papers/how-multi-recipient-kems.pdf>. Section 4 includes higher-arity TreeKEM; this is important prior work, not a new contribution of this manuscript.
- Chevalier et al., *The Art of Bonsai: How Well-Shaped Trees Improve the Communication Cost of MLS*: <https://eprint.iacr.org/2024/746>. Examines tree evolution and degree optimization. Do not directly compare its percentage gains with ours without aligning parameters, baselines, and counted fields.
- Earlier mKEM proof source recorded in the repository: <https://cryptojedi.org/papers/mkem-20220812.pdf>.

These links record sources checked during earlier tasks. They do not mean that all 12 bibliography entries have received a fresh metadata audit on November 5. Recheck current draft versions and venue rules when needed; do not assume the IETF draft-version statements in the paper remain current indefinitely.

## Document production and technical lessons

- Use the bundled workspace dependency loader before document work. Previously resolved Python: `C:/Users/parsa/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe`; Node: `C:/Users/parsa/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe`. Resolve again if unavailable.
- Follow the document/PDF skills and visually inspect rendered output. Packaged `render_docx.py` was attempted but LibreOffice/`soffice.exe` was unavailable. Installed Microsoft Word COM export followed by `pypdfium2` rendering worked.
- Earlier sandboxed attempts could not see D:, sometimes defaulted to C: despite a working-directory argument, or failed Word COM with `E_ACCESSDENIED`. The former restricted profile needed escalation; the profile on November 5 is unrestricted with approvals disabled. Do not copy old escalation arguments blindly. Use an explicit repository path and stop if changing directory fails.
- Some failed renderer attempts also reported temporary-directory cleanup permissions. Those failures were not manuscript errors and were worked around with Word export.
- Prefer a minimal OOXML replacement for an approved one-sentence edit. Validate that equations/tables/references and other package parts remain unchanged. Do not rebuild the audit and figures accidentally.
- The Word DOCX and exported PDFs must have matching text. The highlighted copy should add yellow only and no explanatory annotations. During previous checks the highlighted renders preserved the clean render's red/green channels exactly and only reduced blue where yellow was applied.
- Full-document word-diff highlighting can introduce fragmented marks when wrapping changes. For the epoch-only update the assistant mapped existing highlighted text and preserved later-page annotations rather than treating reflow as new content.
- Git initially treated the ASCII-generated `migration_figure.pdf` as text and reported trailing whitespace/CRLF conversion. PDF cross-reference formatting must not be “cleaned up” as ordinary text. Preserve generated binary artifacts byte-for-byte in staging and verify with raw Git object hashes when needed.
- An attempted `core.autocrlf=false` staging of the entire paper also staged CRLF text without normal normalization and caused large whitespace reports. Text was renormalized separately. Some original quoted review text contains CR characters/trailing spaces; these are historical quotation issues, not scientific failures. Do not churn the manuscript just to silence inappropriate checks on PDF bytes.
- Keep internal review records separate from professor-facing comparison annotations. Historical records can legitimately describe earlier intermediate output (e.g. deletion notes, 126/199 highlights); current output supersedes those snapshots.

Task-local backups/scripts from this continuation, if still present:

`C:/Users/parsa/.codex/visualizations/2026/10/26/01a17952-bf2d-7ac0-a361-16b434269801/`

- `revise_latest.py`, `verify_and_highlight.py`, `latest-paper-revision/`: October 26 five-change preparation and checks.
- `epoch_only.py`, `epoch-revision-2026-10-30/`: October 30 minimal epoch replacement, backups, rendered pages, and `checks.json`.

Do not rerun these scripts without reading them: they refer to fixed dates, baseline files, and snapshot counts, and some assert that backups do not already exist. They are not generic current-state rebuild commands.

## Git milestones

| Commit | Date (Asia/Tehran) | Meaning |
| --- | --- | --- |
| `e4a1c0b` | 2026-10-26 | `feat: add paper info` — earlier paper material in repository history. |
| `48174fc` | 2026-10-26 | `chore: reorganize repository and remove obsolete thesis backups`. |
| `1861c1e` | 2026-10-26 | `docs: revise manuscript after professor review` — broad review revision plus the five subsequent corrections and comparison files. |
| `d8e7f8f` | 2026-10-27 | `feat: delete unnecessary files` — three root-level obsolete/temp files. |
| `0a406e1` | 2026-10-30 | `docs: clarify MLS epoch definition using RFC 9420` — one sentence plus regenerated outputs. |

## Research Agent Skills installation on November 5

Requested repository: <https://github.com/KalarisLabs/research-agent-skills>.

The collection index and five specialist skills were already present and were verified by their local `SKILL.md` files. The collection index recommends selecting relevant specialists rather than installing the entire collection unless explicitly requested. For this paper, the following are available globally under `C:/Users/parsa/.codex/skills/`:

| Skill | Status in this task | Intended use |
| --- | --- | --- |
| `research-agent-skills` | Already installed, verified | Collection index and choosing a relevant specialist. |
| `scientific-writing` | Already installed, verified | Evidence-grounded manuscript drafting/revision. |
| `citation-verification` | Already installed, verified | Bibliographic existence/metadata checking; not a substitute for checking whether a source supports a claim. |
| `literature-review` | Already installed, verified | Structured literature synthesis and gap analysis. |
| `peer-review` | Already installed, verified | Claim/evidence and manuscript assessment. |
| `rebuttal-and-response-to-reviewers` | Already installed, verified | Tracking and answering review feedback. |
| `abstract-and-title` | Newly installed | Titles, abstracts, keywords, and contribution wording. |
| `unslop-academic-writing` | Newly installed | Specific, clear academic prose and a local prose linter. |
| `reproducibility-statement` | Newly installed | Accurate code/data availability, reproducibility, and disclosure statements when required. |

The three new skills were installed with the official local Skill Installer helper from the pinned upstream revision `fa023d6d166562a8de118f59bb73647c0e444b8c`, using paths `skills/abstract-and-title`, `skills/unslop-academic-writing`, and `skills/reproducibility-statement`. Existing skills were not overwritten or claimed to be freshly updated. All nine `SKILL.md` files were verified locally after installation. The full collection was not installed, and no paid service/account was configured. New skills are available from the next turn; invoke them by name or describe the writing task normally. Their presence does not verify scientific correctness or prove publication readiness.

## All 31 original professor comments

The appendix below preserves every original comment from `comment_resolution.json`, with whitespace normalized for readable Markdown. Wording/typos in the comments are otherwise retained. The resolutions are the recorded October 26 actions; explicit later superseding notes are added where needed. “Applied” records an edit, not later professor approval or a guarantee that every issue is scientifically settled.

### Original comment 1 (original PDF page 1)

> حذف

Recorded resolution: Removed the honorific Dr from the author line in the clean manuscript and synchronized source.

Recorded status: **applied**.

### Original comment 2 (original PDF page 1)

> حذف

Recorded resolution: Replaced the coined title with Adaptive Arity and Gradual Tree Migration in Hybrid TreeKEM.

Recorded status: **applied**.

Later context: Superseded title: the professor later asked to remove Gradual. The current title is Adaptive Arity and Tree Migration in Hybrid TreeKEM.

### Original comment 3 (original PDF page 1)

> ابتدا یک جمله بیاورید که منظور از طرحهای هایبرید و مزایای آنها را بیان کند و سپس این جمله را بیاورید.

Recorded resolution: Abstract opens by defining classical/post-quantum hybridization and its motivation.

Recorded status: **applied**.

### Original comment 4 (original PDF page 1)

> قبل از این یک جمله بیاورید و TreeKEM را معرقی کنید.

Recorded resolution: Abstract introduces TreeKEM and its role in MLS before describing the mechanism.

Recorded status: **applied**.

### Original comment 5 (original PDF page 1)

> خواننده نمیداند که چیست. بیان را تغییر دهید.

Recorded resolution: Replaced commit secret in the abstract with a plain description; introduction explains the fresh contribution to the group secret.

Recorded status: **applied**.

### Original comment 6 (original PDF page 1)

> خواننده نمیداند که چیست.

Recorded resolution: Replaced path secrets in the abstract with secret values needed to establish new keys; introduction defines path secret.

Recorded status: **applied**.

### Original comment 7 (original PDF page 1)

> يعنی چه؟ قبلا توضیحی داده نشده!

Recorded resolution: Replaced healthy-tree approximation with a balanced tree whose required internal keys are available.

Recorded status: **applied**.

### Original comment 8 (original PDF page 1)

> ؟؟؟؟؟

Recorded resolution: Replaced modeled payload with public-key and encapsulation data per update and stated exclusions.

Recorded status: **applied**.

### Original comment 9 (original PDF page 1)

> ؟؟؟؟

Recorded resolution: Replaced unexplained modeled cost wording with an explicitly conditional transition example.

Recorded status: **applied**.

### Original comment 10 (original PDF page 1)

> evaluation

Recorded resolution: Abstract now uses security evaluation and describes communication analysis directly.

Recorded status: **applied**.

### Original comment 11 (original PDF page 1)

> جنس این کامیت چیست؟ از جنس يک پیام است؟ چه کسی تولید و ارسال میکند؟ خود MLS چگونه از آن یاد میکند؟

Recorded resolution: Introduction identifies a Commit as an MLS message created and broadcast by a member acting as committer, initiating an epoch; cites RFC 9420 Sections 7.5 and 12.4.

Recorded status: **applied**.

Later context: Later expanded and checked against RFC 9420. The professor subsequently approved the Commit explanation, but rejected the first epoch definition; the approved replacement is recorded above.

### Original comment 12 (original PDF page 1)

> کدام کلیدهای عمومی؟؟؟؟ در جملات قبل حرفی از کلید عمومی نبود که الان در این جمله به آنها ارجاع میدهید!

Recorded resolution: Introduction explains the public encryption keys at tree nodes before discussing transmission cost.

Recorded status: **applied**.

### Original comment 13 (original PDF page 1)

> به نظرم مقدمه نباید مستقیما با MLS شروع شود. بلکه باید با اهمیت تبادل کلید گروهی شروع شود بعد هم با مفاهیم امنیت پساکوانتومی و هیبریدی ادامه یابد و بعد به MLS پرداخته شود.

Recorded resolution: Introduction starts with group key exchange, then quantum and hybrid security, then MLS.

Recorded status: **applied**.

Later context: Later user instruction superseded the separate quantum/hybrid paragraph: it was removed as repetitive. Keep the broader-to-specific introduction flow without restoring that paragraph automatically.

### Original comment 14 (original PDF page 1)

> يعنی چی 
> makes the cost relevant؟؟؟

Recorded resolution: Replaced makes the cost relevant with an explicit explanation that two key/ciphertext components increase update communication.

Recorded status: **applied**.

### Original comment 15 (original PDF page 1)

> in a

Recorded resolution: Rewrote the prior-work sentence with Alwen et al. as subject, removing the ungrammatical phrase.

Recorded status: **applied**.

### Original comment 16 (original PDF page 1)

> حذف

Recorded resolution: Deleted the first-author thesis phrase and its citation from the introduction; retained source provenance in its own section.

Recorded status: **applied**.

### Original comment 17 (original PDF page 1)

> یه جوری نوشتین که انگار یک اصطلاح کاملا یونیورسال است. این اصطلاح خودنان است؟ اگر بله اصلا جالب نیست. از نام معمولی استفاده کنید.

Recorded resolution: Removed TreeCover from manuscript, metadata, headings, and keywords; uses ordinary descriptions of retaining the old tree.

Recorded status: **applied**.

Later context: These terminology changes propagated to later sections and caused highlights on pages without professor comments. The user questioned that scope; later narrow edits must not repeat it silently.

### Original comment 18 (original PDF page 1)

> يعنی چه گره هایی؟؟؟؟ نامفهوم و غیر دقیق است.

Recorded resolution: Introduction states key authentication, private-key availability, and exclusion of removed members for a retained node.

Recorded status: **applied**.

### Original comment 19 (original PDF page 1)

> اینجا هنوز مسئله برای خواننده روشن نیست. باید توضیح دهید که اگر درخت همچنان باینری بماند چه عیبی حادث میشود.

Recorded resolution: Explains why a binary tree can transmit more public keys and common ciphertext components than a shallower tree.

Recorded status: **applied**.

### Original comment 20 (original PDF page 1)

> اول بگویید که KEM چیست و بعد بروید سراغ mKEM.

Recorded resolution: Defines KEM before introducing multi-recipient KEM.

Recorded status: **applied**.

### Original comment 21 (original PDF page 1)

> برای خواننده بگویید که چرا و با چه هدفی این طرحها به سراغ تغییر درخت رفته اند.

Recorded resolution: Explains the depth-versus-recipient tradeoff that motivates changing the tree degree.

Recorded status: **applied**.

### Original comment 22 (original PDF page 1)

> کاور دیگه چيه؟ اگر منظورتون درخت قدیمیه خب نویسین old tree.

Recorded resolution: Uses old tree in the introduction; reserves the mathematical set-cover term for its formal definition in Section 4.2.

Recorded status: **applied**.

### Original comment 23 (original PDF page 1)

> قشنگ مسئله رو باز کنید و ساده بنویسید که معیار مورد نظر برای بازنشسته کردن (کنار گذاشتن) درخت قدیمی چیه؟

Recorded resolution: Our Contribution explains both threshold alternatives for discarding the old tree and the normalization baseline.

Recorded status: **applied**.

Later context: The threshold alternatives are explained in the manuscript, but they remain illustrative efficiency rules and are not cryptographic recovery conditions.

### Original comment 24 (original PDF page 1)

> بیان من در آوردی است (old-tree را به عنوان صفت بکار برده اید). بعد delivery به چه چیزی برمیگردد؟ چه چیزی باید deliver شود؟ ساده و دقیق بنویسید نه تلگرافی و مبهم. introduction باید مسئله را روشن و دقیق بیان کند. بعد هم نوآوریها و نتایج حاصل را بدون ذکر جزئیات بیان کند.

Recorded resolution: Describes who encrypts and distributes which new path secrets using keys from the old tree in complete sentences.

Recorded status: **applied**.

### Original comment 25 (original PDF page 1)

> نباید بگویید نوآوری شما چه چیزهایی نیست. بلکه بگویید چه چیزی هست.

Recorded resolution: States positive contributions and deletes the list of what is not claimed as novel.

Recorded status: **applied**.

### Original comment 26 (original PDF page 1)

> تز؟؟؟؟
> 
> دقیق بگویید چیزی که در این مقاله ارایه میشود چیست؟ یک طرح است یا یک چارچوب یا یک مکانیزم یا یک الگوریتم یا یک سیاست؟ چیست؟

Recorded resolution: Identifies the contribution consistently as a migration mechanism and removes authoritative thesis framing.

Recorded status: **applied**.

Later context: Use migration mechanism consistently, while retaining the distinction between a design proposal and a fully specified/proven cryptographic protocol.

### Original comment 27 (original PDF page 1)

> این بیان غیر مرسوم است

Recorded resolution: Replaces the scope sentence with concrete design, evaluation, and security contributions.

Recorded status: **applied**.

### Original comment 28 (original PDF page 1)

> اصطلاح غیر مرسوم. بیان را ساده و دقیق کنید.

Recorded resolution: Replaces the healthy-tree byte formula label with plain descriptions of the counted components and reference tree.

Recorded status: **applied**.

### Original comment 29 (original PDF page 1)

> این پاراگراف را تخت یک زیربخش با عنوان Our Contribution  بازنویسی کنید

Recorded resolution: Adds an automatically numbered Our Contribution subsection with the mechanism and findings.

Recorded status: **applied**.

### Original comment 30 (original PDF page 2)

> يک زیربخش با عنوان Paper Organisation بیاورید و در آن بگویید بخشهای بعدی شامل چه هستند.

Recorded resolution: Adds an automatically numbered Paper Organisation subsection describing Sections 2 through 8.

Recorded status: **applied**.

### Original comment 31 (original PDF page 2)

> This work

Recorded resolution: Changes the Table 1 row label from Present study to This work.

Recorded status: **applied**.

## Final handoff verification on November 5

- All 31 original comment IDs are included exactly once, along with the initial hybrid-definition request, general review message, later title correction, and later epoch feedback.
- The five user editing requests, highlight-only preference, scope concern, four-ary question, and publication-value discussion are recorded with attribution.
- The original review and current manuscript outputs were inspected; the manuscript was not edited by this logging/skill-installation task.
- This log is deliberately a narrative handoff, not a fresh citation audit, security proof, benchmark report, or a full transcript export.
- Current target venue and next scientific experiment remain undecided. Ask for the user's next task after onboarding rather than assuming a new research program is authorized.

File fingerprints before the November 5 abstract correction (historical snapshot):

- `paper/paper.docx` — SHA-256 `565cd87c6920262f52867c2d56cc98e527e22ce2d01e6da4613e29a0bd3b7077`.
- `paper/paper.pdf` — SHA-256 `2ba16bd50598dd392a3bc604a4d184a28c0254036193078d2871e37465fca3ea`.
- `paper/ParsaniaPaper-Ver1.pdf` — SHA-256 `a77ccd92fa0afdab0b8327ba6695f62f88ba6c666e4693fae7ef350f928f7fd5`.
- `paper/reviews/ParsaniaPaper-Ver1.pdf` — SHA-256 `dbd809a48dec8c5b58ae5d56e22b826d689ede53a149768fdd1154ced22b426e`.


## November 5 follow-up feedback round, message 1

The user requested use of the installed KalarisLabs research skills and explicitly asked to see every manuscript change in chat as exact before/after text.

Professor message, as supplied by the user:

> هنوز کار داره: مثلا در ابسترکت من تا الان چنین عبارتی در هیج مقاله ای تدیده ام: size of key updates  در ابسترکت، MLS آنچنان شناخته شده نیست و باید معرفی بشه.

Interpretation: replace the unclear expression “size of key updates” and introduce what MLS does inside the abstract, rather than assuming readers already know it. The professor's observation about having not seen the wording is a terminology criticism, not evidence that the English phrase has never appeared anywhere.

Applied change 1, introducing MLS before TreeKEM:

Before:

> TreeKEM is the tree-based group key establishment mechanism used by Messaging Layer Security (MLS) to refresh shared keys as group membership changes.

After:

> Messaging Layer Security (MLS) is a protocol that establishes shared keys for end-to-end encrypted group communication. Its TreeKEM mechanism updates these keys as group membership changes.

Applied change 2, naming the communication quantity:

Before:

> Combining both types of cryptography increases the size of key updates.

After:

> Combining classical and post-quantum cryptography increases the amount of data transmitted during these key updates.

The MLS description was checked against RFC 9420 Section 3 on November 5 by the assistant; this is not recorded as a human citation audit. No new citation was inserted into the abstract. The scientific-writing, abstract-and-title, and unslop-academic-writing skills were used. The local prose linter reported no findings for the revised abstract; that editorial result does not validate scientific claims. The independently counted abstract length changed from 233 to 241 whitespace-separated words; no venue word limit has yet been specified.

Scope and verification: only the abstract paragraph changed, with exactly the two substitutions above. The title, introductory definitions (including the approved epoch/Commit text), remaining abstract text, numerical claims, equations, tables, and reference entries were preserved. Only word/document.xml changed inside the DOCX package. Microsoft Word export remained 12 pages. The changed first page was visually inspected; pages 2–12 rendered identically to the previous version. Existing later-page highlight annotations were preserved, no comments were added, and the comparison PDF contains the same text as the clean PDF. Current comparison count: 197 yellow highlights and 13 links. Word, both PDFs, and Markdown source were synchronized. No commit was made.

Task-local backups, script, and checks are in:

`C:/Users/parsa/.codex/visualizations/2026/10/26/01a17952-bf2d-7ac0-a361-16b434269801/abstract-feedback-2026-11-05/`

The preparation script is `abstract_feedback.py` in the parent workspace. Its original generic helper assertion/message mentions sentence replacement; the actual scoped change was two original sentences replaced with three, as shown above. Re-read any dated helper before reuse.

Updated manuscript fingerprints after this correction:

- `paper/paper.docx` — SHA-256 `8e628221ac76036f02eb458273767cbf83b8406224429e7cde10f64e0176772e`.
- `paper/paper.pdf` — SHA-256 `8de3421d7be9b4bf72c133ce51dfe2e83b7bcf708eacb31e572f2804d6f100df`.
- `paper/ParsaniaPaper-Ver1.pdf` — SHA-256 `4e3ffcb1d9128a689995edf61229b1514f6c01102a9bec35bfa62367196fdea3`.
- `paper/publication_work/paper.md` — SHA-256 `0b236a89db2d76e8bf9b973181540cac6d3c5b51e569271c44ccceee42fe2190`.


## November 5 comparison version correction

The user corrected the review workflow immediately after the first new feedback message:

> do not touch ParsaniaPaper-Ver1.pdf and revert your last changes. changes should be in ParsaniaPaper-Ver2.pdf cause i want to send it to my professor i dont want him to read those all again

Applied interpretation: restore the edits to the old comparison file, retain the requested abstract corrections in the current manuscript, and present those corrections in a new second-round PDF. The user wants the professor to see only new changes in this round; this does not request reverting the approved abstract wording in Word/the clean PDF.

- Restored `paper/ParsaniaPaper-Ver1.pdf` from the pre-edit backup and verified that its raw Git object hash matches `HEAD:paper/ParsaniaPaper-Ver1.pdf` at commit `0a406e1`. It is no longer modified in the working tree.
- Created `paper/ParsaniaPaper-Ver2.pdf` from the current clean manuscript with exactly the new MLS introduction/TreeKEM explanation and communication-cost wording highlighted. It has 4 yellow highlight annotations, all on page 1, and none of the old-round highlights on other pages.
- Ver2 has 12 pages, the same text as `paper/paper.pdf`, 13 links, and no comment text or popup notes. Its first page was visually inspected; pages 2–12 render exactly like the clean PDF.
- Current Word, clean PDF, and Markdown retain the two abstract substitutions already shown in chat. No additional manuscript text change was made in this packaging correction.
- Future revisions in this feedback round must update **Ver2**, accumulate new-round changes relative to the frozen Ver1 text, and continue showing each textual before/after in chat. Do not overwrite Ver1 or copy its old highlights into Ver2.
- The earlier paragraph in this log describing the initial November 5 update of Ver1 is historical and is superseded by this correction.
- No commit was requested or made.

Verification fingerprints:

- Frozen Ver1 SHA-256: `a77ccd92fa0afdab0b8327ba6695f62f88ba6c666e4693fae7ef350f928f7fd5`.
- Current Ver2 SHA-256: `fc96137c489b0dbfc16b0b83a7a6f8dd58dd25ab1cce591f5a79edb3a1cddabb`.


## November 5 follow-up feedback round, message 2

Professor feedback supplied by the user:

> در مرجع دهی ها فقط شماره مرجع رو دکر کنید. شماره زیربخشهای مرجع را حذف کنید.

Meaning: in citations, give only the reference number and remove source subsection numbers. Applied consistently to source section, theorem, and table locators so the bracketed citations contain only reference numbers.

Every replacement (one occurrence each):

| Before | After |
| --- | --- |
| `[1, Sections 2 and 3]` | `[1]` |
| `[1, Sections 3 and 12.4]` | `[1]` |
| `[1, Sections 7.4-7.6 and 16.6]` | `[1]` |
| `[2, Section 4]` | `[2]` |
| `[9, Section 6]` | `[9]` |
| `[2, Sections 2.3 and 3.1]` | `[2]` |
| `[12, Theorem 5]` | `[12]` |
| `[2, Table 1]` | `[2]` |

This is an editorial citation-style change, not a change to which sources support the claims. References to this paper's own sections, equations, tables, and theorem discussion were preserved. Bibliographic entries and numbering, all equations and numerical tables, the approved epoch/Commit definitions apart from their citation format, and the previous abstract corrections were preserved. Precise RFC/source locators remain in internal historical/source-verification records; they are no longer printed inside manuscript citations. The October 30 epoch sentence recorded earlier with `[1, Sections 2 and 3]` is therefore now printed with `[1]`.

Exactly eight citation replacements were verified in Word and the matching Markdown source. Exported PDFs contain the same manuscript text and have 12 pages. Visually affected pages 1, 3, 4, and 8 were inspected; the other pages rendered identically to the preceding version. Ver2 retains this round's abstract highlights and marks the simplified citations; it has 23 highlight annotations and 13 links, with no comment text. The changes on later pages in Ver2 now correspond to the professor's new citation-format request. Ver1's SHA-256 was checked and is unchanged. Word, clean PDF, Ver2, and Markdown were saved together. No commit was made.

Task-local script: `reference_numbers_only.py` under this chat's visualization workspace. Backups/rendered pages/checks: `reference-style-2026-11-05/` in the same workspace. These are dated helpers, not generic rebuilding scripts.

Latest file fingerprints:

- `paper/paper.docx` — SHA-256 `c2462780040ca00ad7c22c071e324f514c95c5d49d51d6d3c732d58fd5725119`.
- `paper/paper.pdf` — SHA-256 `17e84643ed5d692f9d38162202d2e4e16a41836c2cd188b2853b9dd5d74a6e8e`.
- `paper/ParsaniaPaper-Ver2.pdf` — SHA-256 `c3662eb27fe0545b1d7c55c426cbc90f7c261d558342fc27aa74ea1e57682026`.
- `paper/publication_work/paper.md` — SHA-256 `4425ca35e9b882c54710ba1c369fcf12389b7c3fdea81f0e6cfac41e9eb593fa`.


## November 5 follow-up feedback round, message 3

Professor feedback supplied by the user:

> در صفحه ۱ به هایبرید treekem اشاره میکنید اما مرجعی نمیدهید. آیا در مرجعی جز مرجع اصلی treekem ذکر شده؟

Meaning: hybrid TreeKEM is mentioned on page 1 without a reference; is it discussed in a source other than the original TreeKEM reference?

Source investigation used the installed citation-verification skill and primary sources. The existing reference [6], Rohan Mahy and Richard L. Barnes, ML-KEM and Hybrid Cipher Suites for Messaging Layer Security, draft-ietf-mls-pq-ciphersuites-06 (21 July 2026), explicitly proposes MLS cipher suites combining ML-KEM with X25519/P-256/P-384. Title, authors, version, date, and relevant content were checked on the official IETF sources by the assistant. The draft supports the classical/post-quantum hybrid MLS approach. It does not by itself specify or prove this paper's exact mKyber migration construction. It remains an Internet-Draft/work in progress, not an RFC.

Verified pinned source: https://www.ietf.org/archive/id/draft-ietf-mls-pq-ciphersuites-06.html

The latest Datatracker page also showed revision 07, dated 1 November 2026. The current manuscript's explicit archived revision-06 citation and matching background description were retained to keep this correction scoped; do not call revision 06 the latest version. A future update to [6] should change the bibliography and associated background wording together after checking the selected version.

Reference [2] was checked for its actual support: it discusses post-quantum mKEMs and higher-arity TreeKEM. Its uses of the word hybrid do not establish this paper's combined classical/post-quantum node construction. Reference [10]'s checked abstract concerns a symbolic proof of standard TreeKEM; its title or use of HPKE must not be mistaken for evidence of the specific hybrid PQ construction. Hybrid in HPKE and a proof's hybrid argument have different meanings from classical/post-quantum hybrid key establishment. The bounded search did not establish a peer-reviewed canonical protocol with the exact name and construction used here; no exhaustive novelty claim is made.

Applied replacement (one occurrence in the introduction):

Before:

> In hybrid TreeKEM, each usable node carries both classical and post-quantum key material.

After:

> An IETF draft proposes MLS cipher suites that combine classical and post-quantum key establishment [6]. Here, hybrid TreeKEM refers to a TreeKEM construction in which each usable node carries both classical and post-quantum key material.

This separates the cited prior hybrid MLS direction from this paper's explicit definition, instead of attaching an unsupported citation to the entire construction. The citation is [6] only, with no source subsection locator. No bibliography entries or reference numbering were changed.

The remaining manuscript text, abstract, equations, tables, earlier citation-format changes, and existing review-round highlights were preserved. Word, Markdown, the clean PDF and Ver2 were synchronized. The PDFs contain identical text and remain 12 pages. Visually affected pages 1–4 were inspected; all other clean pages render identically to the preceding version. Ver2 contains 27 highlights and 13 links with no comment text. Frozen Ver1's checksum remains unchanged. The new content flows from the bottom of page 1 onto page 2. No commit was requested or made.

Task-local preparation script: `hybrid_treekem_citation.py` in this chat's visualization workspace; backups/rendered pages/checks: `hybrid-treekem-citation-2026-11-05/`.

Latest file fingerprints:

- `paper/paper.docx` — SHA-256 `a129c6380b2834dffe9ed18cb630ee3a7367836ee4f9c4887911c653ae88312f`.
- `paper/paper.pdf` — SHA-256 `2caa5f8d02040c2906b3ffed271ac8065c9ebd6258cb6391e2ca7b28c11050d7`.
- `paper/ParsaniaPaper-Ver2.pdf` — SHA-256 `11cc5e7c65bc47bc56ea741b2ed768dc536b6cb8963b022b9964adc4ef2b09c6`.
- `paper/publication_work/paper.md` — SHA-256 `30783134e3a7e2b9b5c920b334c1b50ed273a91e5f59303477446d6b7d2d1525`.


## November 5 follow-up feedback round, message 4

Professor feedback supplied by the user:

> آخرین جمله از پاراگراف اول در ص ۲ کاملا رهاست. منطقا به قبل از خود نچسبیده و بعد از ان هم که پاراگراف تمام میشود. لااقل نتایج کلی بدست امده از مرجع ۳ رو هم دکر کنید.

Meaning: the final sentence of the first paragraph on original page 2 is disconnected from the preceding argument; at least summarize the general results of reference [3]. In the current pagination, the relevant passage is the first complete Alwen/Chevalier paragraph after the continuation of the preceding page's hybrid-definition paragraph. The target was identified by its closing citation to [3], not by blindly assuming the first text block on the reflowed page.

Source checked: Chevalier, Lebrun, Martinelli, and Plut, The Art of Bonsai: How Well-Shaped Trees Improve the Communication Cost of MLS, https://eprint.iacr.org/2024/746 (revision shown: 11 April 2025). The accessible primary-source abstract explicitly reports the classical binary/post-quantum ternary preference and 5-10% communication improvements. Direct PDF retrieval returned HTTP 403, so the assistant relied on that accessible original abstract for these general findings, not on an asserted full-text reading. No new bibliography item was needed.

Applied replacement (one closing sentence expanded into three connected result sentences):

Before:

> Chevalier et al. also examine tree shape and degree as ways to reduce MLS communication [3].

After:

> Chevalier et al. also show that the best tree degree depends on the cryptographic parameter set. In their analysis, binary trees are preferable with classical algorithms, while ternary trees are generally more efficient with post-quantum algorithms. By improving how the tree grows and selecting a suitable degree, they reduce TreeKEM communication by 5-10% for the parameter sets studied [3].

The revision connects [3] to the preceding depth-versus-recipient-cost discussion by explaining the dependence on cryptographic parameters, then states the classical/post-quantum degree result and the reported communication reduction. The 5-10% is expressly attributed to that study's parameter sets. It is not asserted to share the baseline of this manuscript's 44.9% component-cost example, and it does not establish that our chosen degrees are globally optimal.

No other manuscript text, bibliography entries, equations, or table data changed. The earlier corrections and review-round highlights were preserved. Word, clean PDF, Ver2, and Markdown source were synchronized; PDFs remain 12 pages and have identical text. Reflow affected pages 2-9, which were visually inspected; other clean pages render identically to the preceding version. Ver2 now has 32 highlights and 13 links with no comments/popups. Ver1's frozen hash was checked and remains unchanged. No commit was requested or made.

Task-local preparation script: `reference3_results.py` in this chat's visualization workspace; backups/rendered pages/checks: `reference3-results-2026-11-05/`.

Latest file fingerprints:

- `paper/paper.docx` — SHA-256 `bb83f172863a5929d53a2d6dd43dd9054edaa62b9b703d0ce4850f678e0025ec`.
- `paper/paper.pdf` — SHA-256 `8b7302917de62f5ab437a08aa659631357f57db98c0d76b4e961744245386de9`.
- `paper/ParsaniaPaper-Ver2.pdf` — SHA-256 `b07e2de44c7d8ccf89acd417a0bf1573c1d7abe4a9e3e02b496a7ee00578b959`.
- `paper/publication_work/paper.md` — SHA-256 `65cf017c0850fd34a65683237a9551fba107508a2fb252beb789cc5a2f7a1385`.


## November 5 follow-up feedback round, message 5

Professor feedback supplied by the user:

> جمله ی We evaluate the public-key and encapsulation communication costs درست نیست. زیرا public-key و encapsulation که با و به هم وصل شده اند همجنس نیستند.

Meaning: the coordinated terms public-key and encapsulation are not parallel. A public key is a cryptographic object, whereas encapsulation is an operation. The sentence should identify the transmitted objects whose communication costs are being evaluated. The user's message also ended with the token svg; no separate request to draw an image was inferred from it.

Applied replacement (only the opening clause of the quoted sentence):

Before:

> We evaluate the public-key and encapsulation communication costs

After:

> We evaluate the communication costs of transmitting public keys and KEM ciphertexts

The remainder of the sentence, starting with “, including the initial transition cost”, is unchanged. Both coordinated objects are now transmitted data: public keys and KEM ciphertexts. KEM ciphertexts matches the model's counted shared and recipient encapsulation components; it does not broaden the model to include every encrypted path-secret payload, signature, or framing field. The interpretation was checked against the manuscript's existing accounting definitions; no new external claim, reference, experiment, or numerical result was added.

Exactly one clause in the Our Contribution paragraph changed. All other manuscript text, references, equations, and table data were preserved. Word, clean PDF, Ver2, and Markdown were synchronized; both PDFs remain 12 pages and contain identical text. Only page 2's clean rendering changed; it was visually inspected and all other pages rendered identically to the preceding version. Ver2 preserves earlier changes from this review round and now contains 33 highlights and 13 links with no comment text. Ver1's frozen checksum remains unchanged. No commit was requested or made.

Task-local preparation script: `parallel_cost_wording.py` in this chat's visualization workspace; backups/rendered pages/checks: `parallel-cost-wording-2026-11-05/`.

Latest file fingerprints:

- `paper/paper.docx` — SHA-256 `2cdbb29eb4728c0718104207c16d78d2b8c240b1f452629b1d976089b7777bce`.
- `paper/paper.pdf` — SHA-256 `3e5d466c0e63966d973c7c99743c5ebabab4efc0d03745c9377d037982250348`.
- `paper/ParsaniaPaper-Ver2.pdf` — SHA-256 `eeedbc6ee3e012d4e902c7ea5bf634478753a496cb9b7549a47a8b195891313f`.
- `paper/publication_work/paper.md` — SHA-256 `11da12e780a7842138024908e9aadbe250bff8fd471c85aacbbc595f09896f81`.


## November 5 follow-up feedback round, message 6

Professor feedback supplied by the user:

> encryption delivers selected path secrets to members.
> جملاتی مثل جمله بالا معنی نمیده

Interpretation: the sentence compresses the encryption and recovery steps into vague delivery wording. Explain the actors, the public/private keys, and the message carrying the ciphertexts. This is a local clarification, not a new protocol or security claim.

Exact before:

> Path derivation and recipient encryption have different roles: path secrets determine future node keys and the commit secret, whereas encryption delivers selected path secrets to members.

Exact after:

> Members use path secrets to derive updated node keys and the commit secret. The committer encrypts the required path secrets using the public keys of suitable tree nodes and includes the ciphertexts in the Commit message. Recipients use the corresponding private keys to recover the secrets and derive the updated keys [1].

Evidence: checked the primary RFC 9420 text at https://www.rfc-editor.org/rfc/rfc9420.html#section-7.5 . Sections 7.4–7.6 describe path-secret derivation, encryption to public keys of resolution nodes, and recipient decryption/derivation; Section 12.4 connects the update path to the Commit and commit secret. These locators are internal evidence notes only; the manuscript adds the reference-number citation [1]. The assistant inspected the relevant RFC text; this was not a new whole-bibliography audit.

Only the quoted span in the Background paragraph under Tree state and hybrid delivery changed. The surrounding text, equations, tables, and bibliography were preserved. Word, clean PDF, Markdown, and the current Ver2 review PDF were synchronized. Both PDFs remain 12 pages. Ver2 has 37 yellow highlight annotations and 13 links, with no comment text; previous review-round highlights were preserved. Its extracted text exactly matches the clean PDF. Rendered pages 3–9, affected by reflow, were visually inspected; the other pages were pixel-identical to the previous clean rendering. Highlighting changes only the yellow background, not the rendered text. Frozen Ver1 was verified unchanged. No commit was requested or made.

Reproducibility artifacts outside the repository: `C:/Users/parsa/.codex/visualizations/2026/10/26/01a17952-bf2d-7ac0-a361-16b434269801/path_secret_explanation.py` and its stage directory `path-secret-explanation-2026-11-05/`, containing before copies, revised outputs, page renders, and `checks.json`.

Latest SHA-256 fingerprints after message 6:

- `paper/paper.docx`: `c150d3f96cf5c89a6b799a3032d73bfce36967f7c7162c64842892e48bb9dbc7`.
- `paper/paper.pdf`: `4144721742173a408cc67d4fbfecde3042483ab49c1be8765c501d4ad92435ed`.
- `paper/ParsaniaPaper-Ver2.pdf`: `390c5ecf5a31dd680bddcbe6de6978e453b5763a06f7fd36eb3271dc15cef6f0`.
- `paper/publication_work/paper.md`: `e6af6665cc7e8899d00a33d00e528d290b066de05e2cd238c38479434813c73d`.


## November 5 follow-up feedback round, message 7

Professor feedback supplied by the user:

> همینطور عبارتی مثل recipient encryption. منظورتون چی بوده؟

The user requested a simple explanation first, then a correction. Intended meaning: the committer encrypts a path secret for the intended recipients using the appropriate tree-node public keys; recipients recover it with the matching private keys they hold. The old phrase was ambiguous about who performs encryption. It was descriptive shorthand, not a separately defined operation.

This exact phrase in the Background sentence was already removed by the immediately preceding message-6 replacement. No further manuscript edit was needed. The current explanation is:

> Members use path secrets to derive updated node keys and the commit secret. The committer encrypts the required path secrets using the public keys of suitable tree nodes and includes the ciphertexts in the Commit message. Recipients use the corresponding private keys to recover the secrets and derive the updated keys [1].

Rechecked the current Word, Markdown, clean PDF, and Ver2 text. The only remaining substring “recipient encryption” occurs within the different heading “Multi recipient encryption and tree degree”; it does not reuse the rejected standalone expression. That heading refers to the established multi-recipient topic and was not changed in this narrowly scoped response. Reopened primary RFC 9420 Section 7.5 for the encryption/decryption explanation. No source, numeric claim, bibliography, layout, or highlight was changed. Word/PDF/Markdown hashes remain those recorded after message 6. Ver1 remains untouched. Only this session-log entry was added; no commit was requested or made.

Suggested Persian response for the professor (draft, not sent):

> منظورم رمزکردن راز مسیر توسط فرستنده برای اعضای دریافت‌کننده بود؛ فرستنده از کلید عمومی گره مناسب استفاده می‌کند و اعضایی که کلید خصوصی متناظر را دارند، راز مسیر را بازیابی می‌کنند. عبارت recipient encryption مبهم بود، بنابراین آن را حذف کردم و مراحل رمزگذاری و بازیابی راز را به‌صورت صریح توضیح دادم.


## November 5: commit the completed review round

The user approved the simpler Persian explanation and requested a commit with a proper message. The final suggested reply was:

> منظورم این بود که فرستنده راز مسیر را با کلید عمومی گره مربوطه رمز می‌کند و گیرنده‌ها با کلید خصوصی آن را به دست می‌آورند. این عبارت واضح نبود، برای همین حذفش کردم و به جایش همین مراحل را توضیح دادم.

Commit scope: current Word, clean PDF, synchronized Markdown, new highlighted Ver2 review PDF, and this onboarding log. The manuscript revisions address professor feedback on the abstract, reference-number-only citations, hybrid TreeKEM attribution, the summary of Chevalier et al., parallel communication-cost terminology, and explicit path-secret encryption/recovery. The preserved Ver1 baseline is excluded and unchanged. The earlier recorded document/text/layout checks remain applicable; a final Git whitespace check passed. No push was requested.

## November 9: green comments on Ver2

The professor's review copy is C:/Users/parsa/Downloads/2ParsaniaPaper-Ver2-commented.pdf. Its page text matches the committed Ver2 PDF. Fifteen green annotations on pages 2–4 are mapped below. The 37 yellow annotations in the input describe the earlier revision round.

Used the Kalaris Labs scientific-writing and rebuttal-and-response-to-reviewers skills to tie each comment to a concrete change. Grouped neighboring notes when they concern the same sentence or paragraph. The two annotations whose comment is a dash fall at the hyphens in “re-encryption” and “explicit-rejection.” Interpreted them as punctuation notes and revised both phrases into explicit actions.

Evidence checked locally or from primary sources:
- The retained-key example restates the manuscript's Section 5.3 scenario. The communication thresholds say nothing about whether the attacker still holds the matching private key.
- Reference [6], https://www.ietf.org/archive/id/draft-ietf-mls-pq-ciphersuites-06.html , describes hybrid cipher suites. Reference [7], https://datatracker.ietf.org/doc/html/draft-ietf-mls-combiner-02#section-4 , describes using a secret exported from the PQ session as a pre-shared key in the classical session. The cited draft versions remain in the bibliography.
- Reference [9], https://cic.iacr.org/p/1/1/21/pdf , Section 6 and Definition 7, supports the two sets of assumptions and the C2PRI terminology.
- Reference [11], https://csrc.nist.gov/pubs/fips/203/final , identifies the standardized ML-KEM. Reference [2], https://csrc.nist.gov/csrc/media/Events/2024/fifth-pqc-standardization-conference/documents/papers/how-multi-recipient-kems.pdf , gives the mKyber cost parameters and defines amKyber and adaptive corruption in Sections 2 and 3.2.
- Reference [12], https://cryptojedi.org/papers/mkem-20220812.pdf , Figure 6, Theorem 5 and Appendix B.3, supports the FO ciphertext rejection check and the conditional collision resistance argument. The explanation is about the construction proved in [12] and describes the ciphertext that a particular recipient processes.

### Revision 1

Original wording

> It shows why a cost threshold alone cannot establish recovery after compromise; a

Green comments

- Ver2 page 2, annotation 159. “قبل و بعد از آن هر کدام یک جمله کاملا مستقل است. پس این باید نقطه باشد.”
- Ver2 page 2, annotation 161. “خب الان خواننده منتظر است که به او دلیل این "چرا" را بگویید. اما نمیگویید.”

Revised wording

> If the committer uses a public key from the old tree to encrypt a fresh path secret, an attacker who copied the matching private key can recover that secret. The retirement thresholds measure communication savings, so meeting them gives no assurance that the attacker has lost access to fresh path secrets. A

Changed the semicolon to a sentence boundary and gave the concrete case of a copied old private key revealing a fresh path secret. The sentence beginning “A complete computational proof” still records the proof limitation.

### Revision 2

Original wording

> proposed design.

Green comments

- Ver2 page 3, annotation 168. “scheme”

Revised wording

> proposed scheme.

Used the professor’s preferred term “scheme” in the marked sentence.

### Revision 3

Original wording

> The IETF work on ML-KEM and hybrid MLS cipher suites provides a separate route to post-quantum deployment. Revision 06, dated 21 July 2026, specifies cipher-suite choices and remains an Internet-Draft [6]. The Amortized PQ MLS Combiner instead couples two MLS sessions and imports exported post-quantum material into the traditional session [7]. Revision 02 is an expired draft, dated 20 October 2025. Neither draft is an RFC. Our migration retains two structural versions temporarily, but does not run distinct classical and post-quantum MLS sessions.

Green comments

- Ver2 page 3, annotation 170. “يعنی کدام نشست؟ نشست کلاسیک؟ خب بگویید کلاسیک”
- Ver2 page 3, annotation 172. “چه گفتنی دارد؟! بخصوص که قبلتر در مورد نسخه 6 صحبت شده و الان به نسخه 2 برمیگردید!”
- Ver2 page 3, annotation 174. “دو نسخه ساختاری یعنی چه؟ يعنی نسخه 2 و نسخه 6؟ منطقی نیست. نامفهوم است.”

Revised wording

> One IETF draft proposes MLS cipher suites that combine classical and post-quantum key establishment within a single MLS session [6]. A separate draft, the Amortized PQ MLS Combiner, uses a secret exported from a post-quantum MLS session as a pre-shared key in a classical MLS session [7]. During an arity change, our scheme temporarily keeps the old and new ratchet trees in the same MLS session.

Identified the two documents as separate drafts, described the transfer to the classical MLS session, and specified that our migration temporarily keeps the old and new ratchet trees in a single session. Removed the draft revision dates and numbers from this paragraph.

### Revision 4

Original wording

> Different hybridization and update mechanisms

Green comments

- Ver2 page 3, annotation 176. “يعنی چه؟ خب معلومه مکانیزم بروزرسانی و مکنیزم ترکیب دو چیز متفاوت هستند!”

Revised wording

> Combine algorithms within a cipher suite [6] or link two MLS sessions [7]

Identified the mechanism of each draft in the marked Table 1 cell.

### Revision 5

Original wording

> The QSF framework underlying X-Wing gives complementary confidentiality reductions: one relies on KEM IND-CCA security; the other on KEM ciphertext second-preimage resistance (C2PRI) together with the stated Diffie–Hellman assumption [9]. It provides a framework for analyzing other KEM components when those hypotheses hold.

Green comments

- Ver2 page 3, annotation 178. “يعنی چه؟”

Revised wording

> Barbosa et al. analyze the combiner used by X-Wing under two sets of assumptions [9]. One analysis relies on the underlying KEM’s security against chosen-ciphertext attacks (IND-CCA) and assumes the hash function behaves as a pseudorandom function. The other relies on the strong Diffie–Hellman assumption, ciphertext second-preimage resistance (C2PRI) of the KEM, and a hash function modeled as a random oracle. These results guide the analysis of other KEMs that satisfy the same assumptions.

Replaced “complementary confidentiality reductions” with a description of the two security analyses and their assumptions.

### Revision 6

Original wording

> FIPS 203 specifies ML-KEM [11]; mKyber has its own construction and security analysis [2].

Green comments

- Ver2 page 4, annotation 183. “بازهم ارتباط منطقی بین جمله قبل از ; و بعد از آن را نمیفهمم.”

Revised wording

> FIPS 203 standardizes the single-recipient KEM ML-KEM [11]. The multi-recipient scheme used in our cost analysis is mKyber, which Alwen et al. specify and analyze separately [2].

Separated the clauses into two sentences that identify standardized ML-KEM and the distinct multi-recipient scheme used for the cost estimates.

### Revision 7

Original wording

> For ciphertext binding, Alwen et al. prove that their explicit-rejection Fujisaki–Okamoto (FO) mKEM is collision resistant whenever its output hash is collision resistant [12]. In the corresponding accepted-key profile, deterministic re-encryption fixes the recipient ciphertext for each recovered message. A different accepted ciphertext matching an honest target key must therefore yield a different message with the same output hash. This gives recipient-local C2PRI even with the recipient secret key exposed, under the corresponding classical or quantum hash assumption. The property concerns the complete canonical recipient ciphertext; it does not assert that a recipient detects changes to other recipients’ ciphertext components.

Green comments

- Ver2 page 4, annotation 185. “-”
- Ver2 page 4, annotation 187. “-”
- Ver2 page 4, annotation 189. “نامفهوم”
- Ver2 page 4, annotation 191. “ثقیل است. ساده تر بنویسید.”

Revised wording

> For ciphertext binding, Alwen et al. show that their Fujisaki–Okamoto (FO) construction is collision resistant if the hash function used to derive the shared key is collision resistant [12]. During decapsulation, the recipient decrypts the ciphertext and uses the recovered message and the recipient’s public key to recreate the expected ciphertext. If the two ciphertexts differ, the recipient rejects the received ciphertext. For a fixed recipient key, each recovered message yields one ciphertext that passes this check. Two different ciphertexts that pass the check and yield the same shared key must therefore come from two different messages with the same hash. This gives C2PRI for that recipient even if the attacker knows the recipient’s private key, under the corresponding classical or quantum hash assumption. The guarantee covers the shared ciphertext component and the component addressed to that recipient.

Explained the rejection check, the reason a matching shared key would imply a hash collision, and which ciphertext components the guarantee covers. The revised wording resolves the two dash notes.

### Revision 8

Original wording

> Adaptive-corruption confidentiality is a separate property. The distinction between mKyber and amKyber concerns that stronger multi-user model and the available reduction bounds [2]; it does not negate mKyber’s standard IND-CCA guarantee or the FO ciphertext-resistance result.

Green comments

- Ver2 page 4, annotation 193. “هنوز نگفته اید که چیست.”

Revised wording

> Alwen et al. also describe amKyber, a variant of mKyber with a stronger security guarantee. In its security model, an attacker can choose which recipients’ private keys to obtain as the attack proceeds. This is known as adaptive corruption [2].

Defined amKyber on first use and explained what an adaptive corruption allows the attacker to do.

### Revision 9

Original wording

> Primitive security results provide the basis for this protocol analysis; they do not alone establish group recovery with retained historical keys.

Green comments

- Ver2 page 4, annotation 195. “يعنی چه؟”

Revised wording

> These results describe the security of the cryptographic components. To establish recovery for the group, we also need to check whether later Commit messages still encrypt fresh path secrets using public keys whose matching private keys the attacker already holds.

Explained the additional protocol-level recovery check in terms of later Commits and private keys the attacker already holds.

Exported the revised DOCX via Microsoft Word and visually inspected the four affected pages. Ver3 has 12 pages, 36 new yellow annotations on pages 2–4, and 13 links. Reflow affects page 5. Extracted text matches the clean PDF and the planned changes. Equations, bibliography, and all other table cells were verified against Ver2. The downloaded PDF, frozen Ver1 and Ver2, and original annotated review matched their pre-edit hashes.

Files delivered and SHA-256 fingerprints

- paper/paper.docx  c12c689cab2deab1074fbeee54fdeb32a00aa9878c50ffd23d333d2179dc347b
- paper/publication_work/paper.md  f55a665e4491b3ed624f0cd6ba6d3d65c572817b8e0e10899c7d71abedd02eb5
- paper/paper.pdf  0e0da3203d0621e20de014be25d4692496e5965f39e81c2802cecec344062b6e
- paper/ParsaniaPaper-Ver3.pdf  64ae7c8f7a58dc85fdaef1e528ce85eaf673330f2d2810f4af22fd0da44ae0a4

Professor’s input SHA-256  6cd4e4a398677b188adbc4145ed42f2b18dd17bed94effef84ad61f5f4f101ad

## November 11: green comments on Ver3

The professor's input is C:/Users/parsa/Downloads/ParsaniaPaper-Ver3-commented.pdf. Its text matches the committed Ver3. There are 23 green marks on Ver3 pages 4–5. Used the installed Kalaris Labs scientific-writing and reviewer response skills. The green comments and corresponding old and new wording are recorded below.

The professor asked for the meaning of the claim and for the specific theorem. The substantive issue is that the explicit rejection construction in Theorem 5 of Alwen et al. [12] returns a hash of the recovered message for a valid ciphertext and signals rejection for an invalid one. The mKyber decapsulation in [2] includes the ciphertext in its output key derivation and returns a fallback key when its ciphertext check fails. Theorem 1 of the X-Wing paper [9] uses C2PRI in the proof under the strong Diffie–Hellman assumption and the random oracle model. To use that proof approach for Equation (3), the chosen mKyber decapsulation and the combiner assumptions need a separate justification. This is a proof obligation. The draft presents the explanation next to Equation (3), the amKyber paragraph ends after defining adaptive corruption, and the group recovery issue remains developed in Section 5.3.

Primary sources checked by the assistant:

- RFC 9420 Sections 4.1.2 and 4.2 describe the direct path and the public and private views of the ratchet tree. https://www.rfc-editor.org/rfc/rfc9420.html#section-4.1.2
- Alwen et al. [2], Figure 4, Algorithm 13 gives both output branches of mKyber decapsulation. https://csrc.nist.gov/csrc/media/Events/2024/fifth-pqc-standardization-conference/documents/papers/how-multi-recipient-kems.pdf
- Barbosa et al. [9], Definition 7 and Theorem 1, gives the C2PRI condition and the proof based on strong Diffie–Hellman. https://cic.iacr.org/p/1/1/21/pdf
- Alwen et al. [12], Theorem 5 and Appendix B.3, proves the collision resistance bound for their FO construction. https://cryptojedi.org/papers/mkem-20220812.pdf

### Theorem and paragraph logic

- Ver3 p. 4, annotation 245, “to match the selected rejection and output rules”. Professor’s comment “منظورتون چی بوده؟ لطفا جواب بدین نه اینکه ذوباره بدین هوش مصنوعی و ازش بخواین rephrase کنه.”
- Ver3 p. 4, annotation 247, “to the applicable theorem”. Professor’s comment “کدام قضیه؟”
- Ver3 p. 4, annotation 249, “These results”. Professor’s comment “از کدام نتایج حرف میزنید؟ در جملات قبلی نتیجه و دستاوردی ذکر نشده که الان بخواهید در مورد آن توضیح دهید. اصلا کل این جمله ربط منطقی با این پاراگراف ندارد.”

### Equation font

- Ver3 p. 4, annotation 251, “n”. Professor’s comment “$n$ متغیرهای داخل متن همه با فونت فرمول تایپ شوند.”
- Ver3 p. 4, annotation 253, “e”. Green mark with no accompanying text.
- Ver3 p. 4, annotation 255, “d”. Green mark with no accompanying text.
- Ver3 p. 4, annotation 273, “v”. Green mark with no accompanying text.
- Ver3 p. 4, annotation 275, “ps_v”. Green mark with no accompanying text.
- Ver3 p. 4, annotation 277, “ns_v”. Green mark with no accompanying text.
- Ver3 p. 4, annotation 279, “ctx_(v,e)”. Green mark with no accompanying text.
- Ver3 p. 4, annotation 281, “Equation (1)”. Professor’s comment “تمام فرمولها باید با فونت فرمول نوشته شوند.”

### Tree and keys

- Ver3 p. 4, annotation 257, “public node”. Professor’s comment “مگر گره های درخت هم عمومی و خصوصی هستند؟!”
- Ver3 p. 4, annotation 259, “location”. Professor’s comment “منظورتون آدرس در درخت d-ary است؟ یه حرفی از درخت بزنید.”
- Ver3 p. 4, annotation 261, “authorized path”. Professor’s comment “باید تعریف شود منظور از authorized path چیست؟”

### Epoch and tree roles

- Ver3 p. 4, annotation 263, “The new root is the unique authority for deriving the commit secret”. Professor’s comment “يعنی یک موجودیت از جنس مرجع در ریشه قرار میگیرد؟”
- Ver3 p. 4, annotation 265, “a delivery structure”. Professor’s comment “يعنی چه؟”
- Ver3 p. 4, annotation 267, “epoch state”. Professor’s comment “تعریف نشده! state کلی تعریف شد اما epoch state تعریف نشده.”
- Ver3 p. 4, annotation 269, “This logical separation”. Professor’s comment “از کدام جداسازی منطقی حرف میزنید؟”

### Private data

- Ver3 p. 4, annotation 271, “member state”. Professor’s comment “این هم یک state جدید! state epoch state member state ????????”

### Key generation

- Ver3 p. 5, annotation 284, “derivations”. Professor’s comment “چی کی کجا؟ تا الان در چند مقاله دیده اید که مثلا اینطوری بنویسند: classical key derivation”
- Ver3 p. 5, annotation 286, “hyphen in key-generation”. Professor’s comment “خط تیره نمیخواهد. فاصله میخواهد”
- Ver3 p. 5, annotation 288, “hyphen in classical-key”. Professor’s comment “فاصله”
- Ver3 p. 5, annotation 290, “pq-key”. Professor’s comment “اینطوری ننویسید”

### Exact text changes

Original

> For this article, the remaining task is to match the selected rejection and output rules and the hybrid derivation in Equation (3) to the applicable theorem, then analyze recipient eligibility and state evolution during migration. These results describe the security of the cryptographic components. To establish recovery for the group, we also need to check whether later Commit messages still encrypt fresh path secrets using public keys whose matching private keys the attacker already holds.

Deleted from the amKyber paragraph. See the explanation after Equation (3).

Original

> Let n be the number of active members, e the epoch, and d the current arity. The candidate arities are 2, 4, and 8. A public node has a location and, when valid, a classical public key and a post-quantum public key. A member retains the private keys needed along its authorized path.

Revised

> Let n be the number of active members, e the epoch number, and d the arity of the current ratchet tree. We consider arities 2, 4, and 8. A node is identified by its position in its ratchet tree. The public copy of the tree records the classical and post-quantum public keys of each nonblank node. A member’s direct path starts at the parent of its leaf and ends at the root. The member stores the private keys for its leaf and for the nodes on that path whose keys it has received or derived [1].

Original

> During migration the state comprises an old tree, a new tree, a fixed mapping between member identities and new leaves, a tree version, and authenticated transition metadata. The old tree is a delivery structure only. The new root is the unique authority for deriving the commit secret. At most one arity transition is active. This logical separation is needed to prevent receivers from treating a retained old root as an alternative source of epoch state.

Revised

> In this model, the epoch state includes the group context, the ratchet tree, and the secrets used to derive the keys for the current epoch. During migration, members also keep the old tree, a fixed mapping from member identities to leaves in the new tree, and authenticated information identifying the transition and tree version. The committer can use an eligible public key from the old tree to encrypt a path secret for the new tree. A recipient uses the matching private key to recover that secret and derives path secrets up to the root of the new tree. Members derive the commit secret from the path secret at the new root. At most one arity transition is active.

Original

> The adversary may observe, delay, reorder, replay, or modify delivery traffic and may obtain member state through compromise.

Revised

> The adversary may observe, delay, reorder, replay, or modify delivery traffic. Compromising a member may reveal the private data stored by that member, including its tree private keys and any secrets it holds for the current epoch.

Original

> Statements about recovery concern a former compromise after the adversary has ceased obtaining fresh state, with authentication credentials and recipient selection satisfying the stated assumptions.

Revised

> The recovery analysis assumes that the adversary has stopped obtaining new private data from the member and that the stated conditions on authentication and recipient selection hold.

Original

> The node secret feeds separately labeled classical-key and pq-key derivations. Their outputs seed the corresponding key-generation procedures. Domain separation is essential because the two key families and the upward path must not reuse a derivation purpose. Equations (1) and (2) express the proposed design interface; they do not supply the missing byte-level choice of every KDF and encoding.

Revised

> The committer derives two seeds from the node secret. It uses one label for the seed of the classical key pair and another label for the seed of the post-quantum key pair. It passes each seed to the corresponding key generation algorithm. These labels distinguish the two seed derivations from each other and from the derivation of the parent’s path secret. Equations (1) and (2) describe how to derive the node secret and the parent’s path secret. The choice of KDF and the byte encodings remain to be specified.

Original

> Recipient-local C2PRI is the relevant ciphertext-binding property when a hybrid derivation omits a separate copy of the post-quantum ciphertext [9, 12]. Applying that argument to (3) requires matching the selected FO rejection and output rules and the remaining combiner assumptions.

Revised

> Equation (3) omits the post-quantum ciphertext as a direct input to the combiner. Theorem 1 of the X-Wing paper uses C2PRI of the underlying KEM in its proof based on the strong Diffie–Hellman assumption [9]. Theorem 5 of Alwen et al. establishes ciphertext collision resistance for their FO construction, which rejects invalid ciphertexts and returns a hash of the recovered message for valid ones [12]. The mKyber decapsulation in [2] returns a fallback key for invalid ciphertexts and includes the ciphertext when deriving the output key. To use the X-Wing proof approach for Equation (3), we would need to establish C2PRI for the exact mKyber decapsulation used and justify the assumptions of the combiner theorem.

Original

> Continue deriving group state from the new root and reevaluate delivery costs after accepted changes.

Revised

> Continue deriving commit secrets from the new tree and reevaluate delivery costs after accepted changes.

Original

> Figure 1 illustrates the distinct functions of the two tree versions: an old subtree key can deliver a new root path secret without becoming a second root authority.

Revised

> Figure 1 shows how the committer can use an old tree key to encrypt a path secret for the new root. Members use that path secret to derive the commit secret.

Original

> The old root does not derive the new epoch state.

Revised

> Members derive the commit secret from the path secret at the new root.

Original

> Applying them to (3) requires a precise adversarial game and a correspondence between its KDF, encapsulation mechanisms, encodings, and validity checks and those of the selected theorem.

Revised

> As discussed after Equation (3), a proof following this approach must establish the required ciphertext property for the chosen mKyber decapsulation and check the combiner’s assumptions for the KDF, encapsulations, and encodings.

Original

> Members must agree on the active arity, root authority, tree version, frozen mapping, and applicable old keys.

Revised

> Members must agree on which tree supplies the commit secret, its arity and version, the fixed leaf mapping, and the old keys eligible for encryption.

Original

> Consider an attacker that copied a member's state, including a private key from the old tree and the relevant preceding epoch state.

Revised

> Consider an attacker who copied a private key from the old tree and the secrets needed from the preceding epoch.

Original

> the attacker can continue deriving group epoch state.

Revised

> the attacker can continue deriving the group’s secrets for subsequent epochs.

### Equation typography and PDF verification

Converted 80 variable or formula occurrences in the body and Table 3 headings to native Cambria Math objects. The 14 displayed equations already used native Word equations in Cambria Math. Their content and formatting were verified at the XML level. The Word text matches the planned edits. The Markdown source records the same prose and formula notation. Kept the Table 2 discussion together after Word reflow split a numerical expression across pages.

Ver4 has 12 pages and 168 yellow highlight rectangles on pages 4–11. Some rectangles cover different lines or subscript levels of the same edit. The deleted passage has no replacement highlight at the deletion site. The later highlights correspond to equation typography and the associated consistency edits. Reviewed the reflowed pages, verified the clean and annotated PDFs have identical text, and confirmed there are 13 links. Verified the prior review PDFs and the professor's input against their original hashes.

Files delivered and SHA-256 fingerprints

- paper/paper.docx  68932ea2285862e6eb71e6dd83d5bd7d95c9db29f78c7e03823951641df02462
- paper/publication_work/paper.md  05142278e20e1bcf14e06b3dd5241560f44406b570211cea8235611bde50c0fc
- paper/paper.pdf  f11fe30468de5c5873a05b88068384218b84b7c5e8b5ff0be875aa8e54861e16
- paper/ParsaniaPaper-Ver4.pdf  c9cae19b2bbb186cb688d3fbc04b23783dce0a7045a632ae7b269dbcf66035d5

## November 11: conditional C2PRI result in Ver4

At the user's request, replaced the C2PRI argument in Section 2.3 with the argument from both output branches of mKyber decapsulation. Algorithm 9 of Alwen et al. [2], lines 16 and 18, includes the recipient ciphertext in the KDF input for either outcome. The revised argument assumes unambiguous encoding and collision resistance of the final KDF. The separate description of Alwen et al.'s FO result [12] remains in Section 2.3. Checked the cited algorithm at https://csrc.nist.gov/csrc/media/Events/2024/fifth-pqc-standardization-conference/documents/papers/how-multi-recipient-kems.pdf .

Exact revised spans:

> For a fixed recipient, mKyber includes (u,v_i) in the final KDF input whether the re-encryption check passes or fails (Algorithm 9 in Alwen et al. [2]). With unambiguous encoding, two distinct recipient ciphertexts that yield the same shared key therefore give a KDF collision. Thus, per-recipient C2PRI follows under the assumption that the final KDF is collision resistant.

> Using the conditional C2PRI result from Section 2.3 in the X-Wing proof approach for Equation (3) still requires justifying the other assumptions of the combiner theorem.

The second span follows Equation (3). It references the conditional result and preserves the obligation to justify the other combiner assumptions. Verified exactly two manuscript text replacements. Both PDFs have 12 pages. The review copy keeps the Ver4 highlights with positions updated for reflow.

Current SHA-256 fingerprints

- paper/paper.docx  bfd7369f5878505de1af7b4163d95fe90f2fbf8c31b82174a2a0cf9a4ef58ec3
- paper/publication_work/paper.md  25b7fe80cc4bc7d85d284db6d25c7680ae34723b9b811edcdf935ae46c188cbf
- paper/paper.pdf  387e363391ffec0f6f1aee9e2014b1ffa755cde4229cc5902400a20016c6ca60
- paper/ParsaniaPaper-Ver4.pdf  8c96a7624a0191e91a388e091d12f3bc75e8ab36ef09d77d0437f3d3904d003a

## November 11: mathematical variable typography

The user noticed that symbols such as n and v still looked like ordinary letters. Inspection showed native Word equations in Cambria Math with upright math styling. Applied math italics to variables and variable indices in the inline notation and displayed equations. Operators, function names and descriptive labels retain their upright styling. The source notation and manuscript prose are unchanged. See the NIST typesetting convention at https://www.nist.gov/pml/special-publication-811/nist-guide-si-chapter-10-more-printing-and-using-symbols-and-numbers .

Checked all 95 Word math objects against the previous symbols and verified the rendered 12-page review PDF. The highlights include the revised variable styling.

Current SHA-256 fingerprints

- paper/paper.docx  70715fc7289271e715da3cf7ca1c3ef7babeb2b6fe4e5e44b8a11a0380c08778
- paper/paper.pdf  a809ff878157bacdb34a0490436fff9b20db4d5ee3a8012803ec5ef8075c7261
- paper/ParsaniaPaper-Ver4.pdf  cc65f715cf5fe08d1ebc9cc0dea953d09d4416714569c2ee91df0c7c9e629ea1

## November 13: Ver5 chat feedback, comment 1

Professor's comment, relayed by the user

> عنوان ۳.۲ یعنی چه؟ مشتق کردن و کپسوله کردن گره؟؟؟؟ مشتق کردن گره یعنی چه؟ کپسوله کردن گره یعنی چه؟
> سوالات من به همین سادگی اند: عبارت 《مشتق کردن گره》 ذاتا معنی مورد نظر شما رو نداره. مشتق کردن گره یعنی از یک گره چند تا گره بسازیم. پس در کار شما معنی نمیده. واضح شد؟

Used the Kalaris Labs scientific writing and reviewer response skills. Section 3.2 describes deriving a node secret and a parent path secret, followed by key encapsulation using recipient public keys. Revised the heading and the introductory sentence that repeated the same ambiguous wording. Both edits appear on page 4.

Original

> Node derivation and encapsulation

Revised

> Secret derivation and key encapsulation

Original

> We use separate labels for node derivation and upward path derivation:

Revised

> We use separate labels to derive the node secret and the parent’s path secret:

Verified the two replacements against the Ver4 text, inspected the reflow on page 4, and confirmed the other eleven clean pages render identically. Ver5 has three yellow rectangles covering the two revised spans and preserves the 13 links. The final Ver4 review PDF is the baseline for subsequent comments in this round.

SHA-256 fingerprints

- paper/paper.docx  8d2d36648ce8e963e3e97879b5dc394781117c96c7a9fe1dc6a5bf762966a79d
- paper/publication_work/paper.md  d6c9d61dbb893daba60910a1777273c9f68305f9f54d30639457059ca230d55e
- paper/paper.pdf  ebf201f13e010be487c1494ee3d04f890cb65f05cd9e1534445a71cc3573a219
- paper/ParsaniaPaper-Ver5.pdf  d996dcc23d88ac8e2d32a4db8770f75ec5f78eac99676e4e84cb7ccf402bee22
- Ver4 baseline PDF  cc65f715cf5fe08d1ebc9cc0dea953d09d4416714569c2ee91df0c7c9e629ea1

## November 13: Ver5 chat feedback, comment 2

Professor’s wording, relayed by the user

> در این جمله node با node identity جایگزین میشه.
> در خط دوم از 3.2 هم epoch باید به epoch number تبدیل بشه.
> من اگه بخوام بنویسم بجای upward path derivation.... خیلی ساده مینویسم: با داشتن ps_v مقدار راز گره والد به صورت زیر محاسبه میشود ps_parent(v)=...

Applied the feedback to the context field list and introduced each equation separately. The parent quantity in Equation (2) is a path secret. The manuscript separately uses “node secret” for the quantity in Equation (1).

Original

> Context ctx_(v,e) identifies the relevant group, epoch, tree version, arity, and node. We use separate labels to derive the node secret and the parent’s path secret:

Revised before Equation (1)

> Context ctx_(v,e) identifies the relevant group, epoch number, tree version, arity, and node identity. The node secret is computed as follows:

Added before Equation (2)

> Given ps_v, the parent’s path secret is computed as follows:

Word XML and PDF text checks confirm the two equations and surrounding manuscript content. Ver5 retains the revised heading from comment 1 and highlights the cumulative edits against Ver4. Page 4 was visually checked. Both PDFs have 12 pages, and Ver5 retains 13 links.

Current SHA-256 fingerprints

- paper/paper.docx  bb4a7b46ea234c443f6a36ac39f90a52b7e9773c3e0fb62f22b65c9f801811db
- paper/publication_work/paper.md  e0b6e6100178d20effcdac07866d1c2a04ae5756f2c98ff9cc9cd9f6d3150174
- paper/paper.pdf  9ca1cc0744757b0f5e267f2419ad1bc62c6266a07d1274c99c44c8ce2f34665e
- paper/ParsaniaPaper-Ver5.pdf  ca94502687f4f88769bc94d64cf4babd3cec7818ec6551bb7d14615a6712b72e

## November 13: Ver5 chat feedback, comment 3

The professor said the clause “, even if a public key remains stored” at the end of the first paragraph of Section 3.1 was unclear and asked to remove it.

Original

> A node may also become ineligible because its secret was available to a removed member, even if a public key remains stored.

Revised

> A node may also become ineligible because its secret was available to a removed member.

Verified this deletion in the Word, Markdown and PDF text. Inspected the reflow on pages 4 and 5. Ver5 retains the six highlight rectangles from this review round and 13 links. The deleted clause leaves no text to highlight.

Current SHA-256 fingerprints

- paper/paper.docx  0a3d7f47426d5675db2de2a775654a1ec6a51c6f09d809aed73d77c076681a1f
- paper/publication_work/paper.md  db369cb717413a1987f666235b0d7842bf57018befeaf422bab913a7c19cea20
- paper/paper.pdf  eba7b33ddc16cbff1cd5428d68fc91ed0d26589d596435db68fdd10a1479a7f0
- paper/ParsaniaPaper-Ver5.pdf  7f1ffc89c260079d2b5eae8d5fae7d8ae76f1f41930de44b30bc9891cf0140de

## November 13: Ver5 chat feedback, comment 4

Professor’s question, relayed by the user

> در بخش ۳ چه چیزی رو دارین توضیح میدین؟
> Section 3 defines the group state and cryptographic construction.
> ساختار رمزنگاشتی چی رو دارین توضیح میدین؟

The user first asked for an explanation of the comment, then requested the edit. Revised the Section 3 summary under Paper Organisation to state which secrets and keys are derived and who encrypts the path secrets.

Original

> Section 3 defines the group state and cryptographic construction.

Revised

> Section 3 defines the group state and explains how members derive path secrets and node keys and how the committer encrypts path secrets for recipients.

Verified this one sentence replacement in the manuscript and checked the new highlight on page 2. Ver5 has 12 pages and retains the earlier highlights on page 4 and the 13 links.

Current SHA-256 fingerprints

- paper/paper.docx  99e5044bd7995536997d106116a2d561ae708f7ed6572c6d9b285e949f12b9d3
- paper/publication_work/paper.md  01b0e9dbe52a894507eda829d7d475af2a58d7aa6b67dac25262204aea7b712a
- paper/paper.pdf  477ef4fe9d9cf043df5631ecb9d7690a47c6770e8588d836c60880198838f375
- paper/ParsaniaPaper-Ver5.pdf  2402acd1bac22e2ecc2e70237503ab84135e2609ee905ed191a30b4299aba571

## November 18: Ver5 chat feedback, comment 5

Professor’s request, relayed by the user

> یکی دو جمله هم بین بخش۲ و ۲-۱ توضیح بدین که اصلا در بخش ۲ قراره چه چیزهایی گفته بشه.

Previously, Section 2.1 followed the Section 2 heading directly. Added the following paragraph between them.

> We first review how TreeKEM distributes path secrets in MLS and how related proposals combine classical and post-quantum key establishment. We then discuss how multi-recipient encryption and tree degree affect communication costs and which security guarantees for KEMs and their combiners inform our analysis.

Verified the addition against the Word, Markdown, and PDF text. Inspected the new paragraph on page 3 and the reflowed pages. Ver5 remains 12 pages and highlights the cumulative changes against Ver4.

Current SHA-256 fingerprints

- paper/paper.docx  2cd69b8e5e94eef921bc2fa257071608e8715079994d1a0fab6bf931c9e105b0
- paper/publication_work/paper.md  3f5a8fbe939bb51bb0c194f1e1df92bd205148622b1f0f31c1ab5e9053888a89
- paper/paper.pdf  9ad8f6c3fa8214ab8248694d863f90fae61368562a1343fbe744dc9084ad9264
- paper/ParsaniaPaper-Ver5.pdf  dd9d6be52a21765d2f7d7e0c9705295826a5bde6f102234822b64d1e53b6721a

## November 26: green comments on Ver5

The professor’s annotated PDF is C:/Users/parsa/Downloads/Parsania-Ver5-commented4-8-405.pdf. Its text matches the committed Ver5. It contains 20 green marks on pages 1–4. The request names Ver6 as the new deliverable and mentions Ver4 in the highlight instruction. Interpreted the latter as Ver6, with Ver5 as the comparison baseline. Used the Kalaris Labs scientific writing and reviewer response skills.

### Transcribed comments

- Ver5 page 1, annotation 870, “Keyword list”. post-quantum cryptography رو هم اضافه کنید.
- Ver5 page 1, annotation 872, “Each nonblank node”. مگر گره خالی هم داریم؟ به نظرم کلمه nonblank اضافی است.
- Ver5 page 1, annotation 874, “suitable”. some
- Ver5 page 1, annotation 876, “an epoch is a group state”. بازنویسی جمله
- Ver5 page 2, annotation 879, “Section 3 overview and TreeKEM placement”. يعنی بخش 3 جزئیات TreeKEM را بیان میکند؟ خب قسمتی از بخش 2 هم که TreeKEM را مرور میکند. بهتر است يک بخش را کامل به مرور کامل TreeKEM تخصیص دهید.
- Ver5 page 2, annotation 881, “and the rule for discarding the old tree”. اين هم جرئی از هموم مکانیزم مهاجرت است دیگه. نه؟ پس اینجا گفتن نداره.
- Ver5 page 2, annotation 883, “migration mechanism”. proposed
- Ver5 page 2, annotation 885, “security conditions”. شرایط امنیتیش رو بررسی میکنه یا خود امنیتش رو؟ ساده بنویسید: analyzes the security of the proposed mechanism.
- Ver5 page 3, annotation 969, “HPKE naming sentence”. این جمله منطقا چه ربطی به قبل از خودش داره؟ لطفا در ایتا برام توضیح بدین.
- Ver5 page 3, annotation 971, “m in m-ary in the body”. فونت فرمول
- Ver5 page 3, annotation 973, “m in m-ary in Table 1”. (Green mark with no accompanying text.)
- Ver5 page 3, annotation 975, “Tree degree is a pre-existing optimization variable”. يعنی چه؟
- Ver5 page 4, annotation 954, “under precise component assumptions”. يعنی چه؟ لطفا در ایتا پاسخ دهید.
- Ver5 page 4, annotation 956, “(u,v_i)”. نمیتواند متغیر را بیاورید و دقیقا نگویید که چیست.
- Ver5 page 4, annotation 958, “Established KEM security and protocol scope”. این عنوان خیلی نانلموس است. احیانا منظورتون این نیست: Scope and Security of Established KEM Schemes
- Ver5 page 4, annotation 991, “nonblank”. حذف
- Ver5 page 4, annotation 993, “A blank node has no usable shared node key.”. حذف چیزی که نیست کلید هم ندارد. و این موضوع گفتن ندارد.
- Ver5 page 4, annotation 995, “group context”. يعنی چه؟
- Ver5 page 4, annotation 997, “eligible”. از چه نظر؟ آیا کلیدی انتخاب میشود که خصوصی متناظر با آن در اختیار کسی که گروه را ترک کرده نباشد؟ چرا توضیح نمیدهید؟
- Ver5 page 4, annotation 999, “matching”. corresponding

### Exact manuscript revisions

Annotations 874

> suitable keys from the old tree

Changed to

> some keys from the old tree

Annotations 870

> TreeKEM; Messaging Layer Security; hybrid key establishment; multi-recipient KEM; adaptive tree arity; tree migration

Changed to

> TreeKEM; Messaging Layer Security; hybrid key establishment; multi-recipient KEM; adaptive tree arity; tree migration; post-quantum cryptography

Annotations 872

> Each nonblank node contains a public encryption key.

Changed to

> The tree records the public encryption keys assigned to its nodes.

Annotations 876

> In MLS, an epoch is a group state in which a fixed set of authenticated members share an epoch secret used to derive keys for protecting their messages [1].

Changed to

> An MLS group progresses through numbered epochs. In each epoch, a fixed set of authenticated members shares an epoch secret from which they derive keys to protect their messages [1].

Annotations 879

> Section 2 reviews TreeKEM, hybrid key establishment, and related work.

Changed to

> Section 2 reviews standard TreeKEM in Section 2.1 and then discusses hybrid key establishment and related work.

Annotations 879

> Section 3 defines the group state and explains how members derive path secrets and node keys and how the committer encrypts path secrets for recipients.

Changed to

> Section 3 specifies the group state, key derivation, and path secret encryption for the proposed hybrid TreeKEM scheme.

Annotations 881, 883

> Section 4 presents the migration mechanism and the rule for discarding the old tree.

Changed to

> Section 4 presents the proposed migration mechanism.

Annotations 885

> Section 5 analyzes its security conditions.

Changed to

> Section 5 analyzes the security of the proposed mechanism.

Annotations 879

> Tree state and hybrid delivery

Changed to

> TreeKEM in MLS

Annotations 958

> Established KEM security and protocol scope

Changed to

> Scope and Security of Established KEM Schemes

Annotations 954

> KEM combiners have established security guarantees under precise component assumptions [8].

Changed to

> Giacon et al. describe KEM combiners that preserve security against chosen-ciphertext attacks when at least one component KEM is secure against those attacks and the combiner satisfies the assumptions of its proof [8].

Annotations 991

> The public copy of the tree records the classical and post-quantum public keys of each nonblank node.

Changed to

> The public copy of the tree records the classical and post-quantum public keys assigned to its nodes.

Annotations 993

> A blank node has no usable shared node key. A node may also become ineligible

Changed to

> A node may become ineligible

Annotations 995

> In this model, the epoch state includes the group context, the ratchet tree, and the secrets used to derive the keys for the current epoch.

Changed to

> In this model, the epoch state includes the group context, the ratchet tree, and the secrets used to derive the keys for the current epoch. The group context records information that identifies the group and its current cryptographic state, including the group identifier, epoch number, cipher suite, and hashes of the ratchet tree and confirmed handshake transcript [1].

Annotations 997

> The committer can use an eligible public key from the old tree to encrypt a path secret for the new tree.

Changed to

> The committer may use an authenticated public key from the old tree to encrypt a path secret for the new tree only if the intended recipients hold the corresponding private key and no removed member knows it.

Annotations 999

> A recipient uses the matching private key

Changed to

> A recipient uses the corresponding private key

Replaced the original mixed TreeKEM and hybrid delivery paragraph

> An MLS ratchet tree associates members with leaves and distributes private state according to subtree membership. Members use path secrets to derive updated node keys and the commit secret. The committer encrypts the required path secrets using the public keys of suitable tree nodes and includes the ciphertexts in the Commit message. Recipients use the corresponding private keys to recover the secrets and derive the updated keys [1]. This separation is retained in the proposed scheme. The hybrid output is an encryption input for path-secret transport; it is not itself the group epoch secret. The term hybrid in Hybrid Public Key Encryption denotes a KEM–KDF–AEAD composition [5]; it does not by itself mean a classical/post-quantum combiner. Integration must ultimately use the authenticated group context and the full MLS key schedule [1].

New text in Section 2.1

> An MLS ratchet tree is binary, and each member occupies a leaf. The tree records public keys, and members hold the private keys available to them for their own leaf and the nodes above it. When a Commit updates the tree, the committer generates a fresh path secret and derives a sequence of path secrets toward the root. It uses these secrets to derive fresh keys for the updated nodes [1].
>
> The committer uses Hybrid Public Key Encryption (HPKE) to encrypt each path secret under the public keys of nodes that cover the intended recipients. The update path in the Commit carries the fresh public keys and the encrypted path secrets. Each recipient decrypts a path secret and derives the key pair for its associated node and the updated key pairs above that node. Members derive the commit secret from the last path secret and use it in the MLS key schedule for the next epoch [1, 5].

New Section 2.2 heading and opening

> Hybrid key establishment in MLS
>
> Our scheme uses the output of hybrid key establishment to derive the key that encrypts a path secret. Members use the recovered path secret to derive updated tree keys and the commit secret. Integration must ultimately use the authenticated group context and the full MLS key schedule [1].

The existing paragraph on the two MLS drafts follows the new Section 2.2 opening. Former Sections 2.2 and 2.3 are now Sections 2.3 and 2.4. Updated the two references to the C2PRI and FO discussion from “Section 2.3” to “Section 2.4.”

Table 1, Chevalier et al.

> Tree degree is a pre-existing optimization variable

Changed to

> Studies how tree degree affects the cost of TreeKEM updates

Added before the mKyber ciphertext pair

> Here, u is the ciphertext component shared by all recipients, and v_i is the component for recipient i.

Formatted m in “m-ary variant” and “m-ary TreeKEM” as italic equation symbols in the prose and Table 1.


### Source checks and suggested replies

RFC 9420 Sections 3.1, 4, 7.4–7.6, 8.1 and 12.4 support the MLS epoch, ratchet tree, update path, group context and commit secret explanations. The RFC has blank node positions. The revised key sentences describe the keys that exist, and the draft removes the redundant sentence about blank nodes. Source: https://www.rfc-editor.org/rfc/rfc9420.html .

RFC 9180 specifies HPKE, which is used to encrypt path secrets in RFC 9420. The off-topic explanation of the word hybrid was replaced with the direct explanation of HPKE’s role. Source: https://www.rfc-editor.org/rfc/rfc9180.html .

The authors’ KEM combiners paper [8] supports the separate chosen-ciphertext security statement. Source: https://eprint.iacr.org/2018/024 . Algorithm 9 in [2] identifies the mKyber recipient ciphertext components and the two inputs to the final KDF. Source: https://csrc.nist.gov/csrc/media/Events/2024/fifth-pqc-standardization-conference/documents/papers/how-multi-recipient-kems.pdf .

Suggested Eitaa replies for the user to send

> آن جمله را گذاشته بودم چون واژهٔ «هایبرید» هم در نام HPKE آمده و هم در طرح ما، ولی در آن نقطه ارتباطش روشن نبود. در نسخهٔ جدید فقط در توضیح TreeKEM گفته‌ام که MLS برای رمزکردن رازهای مسیر از HPKE استفاده می‌کند.

> منظورم این بود که در طرح‌های مرجع ۸، اگر دست‌کم یکی از KEMها در برابر حملهٔ متن رمزِ انتخابی امن باشد و فرض‌های اثباتِ ترکیب‌کننده برقرار باشند، KEM ترکیبی هم در برابر همان حمله امن است. همین شرط را در متن صریح نوشته‌ام.

Checked the numbered headings, equations, unchanged bibliography, highlight appearance, and all bibliography link destinations. Ver6 has 13 pages. Its 46 yellow highlights mark changes in the November 26 round. The professor’s input and prior review PDFs match their original hashes.

SHA-256 fingerprints

- paper/paper.docx  82ce20f8f4e20e2476236f98c0592c5a0b9c8d9f608b1e10287c470082ba9b70
- paper/publication_work/paper.md  0cf691584fb515eeed15a5074cd09b5f6b29a00570e5100dcd6be7d0bbc2535d
- paper/paper.pdf  c83bfae6718ff3a7c442cb9c3ccd5a0e77bbf29e00f70786ceba67b15f54f105
- paper/ParsaniaPaper-Ver6.pdf  db626248c69df560888a9b3435c75355a1ae35b43304788611852767e1f31087

## November 26: Ver6 follow-up edits

The user requested citation [1] alone in Section 2.1 and removal of the final sentence in the opening paragraph of Section 2.2.

- Section 2.1: “for the next epoch [1, 5].” → “for the next epoch [1].”
- Section 2.2: deleted “Integration must ultimately use the authenticated group context and the full MLS key schedule [1].”

Verified the two PDF text changes on page 3. The bibliography numbering and the destinations of its links were preserved. Ver6 still highlights the full set of edits relative to Ver5.

Current SHA-256 fingerprints

- paper/paper.docx  9b68116d5b13f47bff1a8f700b9ef5a7863053d2790b2ee20519c6eb579b7871
- paper/publication_work/paper.md  ea3ee875473557ecb5940c4d69a5bd71e9a1b84102929da725014fcb99b2ec31
- paper/paper.pdf  754fffb2ca0e5472f7a9e037ce33287510e5249d01239f7dfba397b5d77016c0
- paper/ParsaniaPaper-Ver6.pdf  8d320e7c6fbcf40a8f12b5facaf9c3df6cd479af3a22df1be072e69c26a15130

## November 28: seven follow-up questions on Ver6

Used the established Kalaris Labs scientific writing and reviewer response workflow. The professor asked the following questions, relayed by the user.

1. Explain canonical in “Encode(pk_v) denotes the canonical classical recipient public key.” Why would a reader confuse it with a post-quantum ciphertext?
2. Explain the difference between KDF and KDFExpand and add a table of symbols.
3. Confirm whether a TreeKEM update refreshes secrets toward the root and encrypts for relevant recipients at each level. Make those steps explicit.
4. Define what group means in the discussion of epoch state and derivation context.
5. Before the recipient-node paragraph, explain the contents of the update path and when encapsulation happens.
6. Define B_d and B_dprime separately and resolve the ambiguous pronoun “their.”
7. Explain what “safety margin” means.

The prescribed format for Encode gives both sides the same public-key bytes. The reader had no reason to infer a ciphertext, so the negative sentence was deleted. The KDF explanation distinguishes combining inputs from expanding an existing secret for a labeled use. It does not select an implementation for the proposed scheme. In standard MLS, an updating member generates a new leaf key pair, then samples the first path secret at a parent. A level can use one encryption when one usable key covers the intended sibling subtree, or several when it does not. The group is the authenticated members sharing the current epoch secret. The update path now identifies the announced keys and ciphertexts and says that encapsulations use existing recipient public keys before path-secret encryption. The migration equation still compares projected savings after transition cost against a byte threshold. No threshold value was introduced.

Source checks: https://www.rfc-editor.org/rfc/rfc9420.html#section-7.4 for fresh tree keys and path secrets, https://www.rfc-editor.org/rfc/rfc9420.html#section-7.5 for recipient coverage, and https://www.rfc-editor.org/rfc/rfc5869.html#section-2 for the distinction between an expansion step and a complete key derivation function.

### Exact source edits

Before

> When a Commit updates the tree, the committer generates a fresh path secret and derives a sequence of path secrets toward the root. It uses these secrets to derive fresh keys for the updated nodes [1].

After

> When a member updates the tree through a Commit, it generates a fresh key pair for its leaf and samples a fresh path secret for the first parent it updates. From that secret, it derives the path secrets toward the root and uses them to generate new key pairs for the updated parent nodes [1].

Before

> The committer uses Hybrid Public Key Encryption (HPKE) to encrypt each path secret under the public keys of nodes that cover the intended recipients.

After

> At each updated level, the committer sends the path secret to members in the sibling subtree. It uses Hybrid Public Key Encryption (HPKE) to encrypt one copy for each usable node key needed to reach those members. One copy suffices if they all share the corresponding private key.

Before

> The group context records information that identifies the group and its current cryptographic state, including the group identifier, epoch number, cipher suite, and hashes of the ratchet tree and confirmed handshake transcript [1].

After

> The group is the set of authenticated members sharing the epoch secret for the current epoch. The group context records the group identifier, epoch number, cipher suite, and hashes of the ratchet tree and confirmed handshake transcript [1].

Before

> identifies the relevant group, epoch number, tree version, arity, and node identity. The node secret is computed as follows:

After

> contains the MLS group identifier, epoch number, tree version, arity, and node identity. The node secret is computed as follows:

Before

> denotes the canonical classical recipient public key. It is not a post-quantum ciphertext.

After

> gives the bytes of the recipient’s classical public key in a prescribed format. This format lets the sender and recipient supply the same key bytes to the KDF.

Previously the Section 3.2 heading was followed directly by the path-secret definitions. Added the Table 2 introduction and notation table before the heading and the KDF paragraph after it.

Table 2 lists the symbols used in the protocol description and cost analysis.

@table Notation used in the protocol and cost analysis
Symbol | Meaning
n, e, m, d, d′ | Active member count, epoch number, general tree arity, current arity, and target arity, respectively.
v, parent(v), i, j | Tree node, its parent, recipient index in mKyber, and path level index, respectively.
ctx_{v,e}, label_{v}, aad_{v} | Derivation context, combiner label, and authenticated associated data, respectively.
ps_{v}, ns_{v}, ps_{target} | Path secret and node secret at node v, and path secret selected for encryption, respectively.
pk_{v}^{C}, ss_{v}^{C}, ct_{v}^{C} | Classical recipient public key, classical shared secret, and classical KEM ciphertext, respectively.
ss_{v}^{PQ}, hs_{v} | Post-quantum shared secret and hybrid shared secret, respectively.
(u,v_{i}), (u_{j},w_{j,v}) | Common and recipient ciphertext components in mKyber, and the corresponding pair at level j for node v in this scheme.
k_{v}, nonce_{v}, c_{v}^{path} | Encryption key, nonce, and authenticated ciphertext of the path secret, respectively.
KDF, KDFExpand, Encode | Combiner derivation, labeled expansion from an existing secret, and prescribed byte encoding, respectively.
q_{e}, B_{d}, B_{d′}, B_{tr}, Δ | Forecast update count, costs per update at current and target arities, charged transition cost, and minimum required net saving. Costs and savings are in bytes.
S, M(v), C | Intended recipient set, current leaves covered by node v, and selected cover of recipient nodes, respectively.
C_{leaf}, C_{ideal}, C_{new}, C_{old} | Recipient node counts for individual delivery, the fully populated reference, the new tree, and the old tree, respectively.
H_{new}, H_{old}, θ_{new}, θ_{old} | Normalized delivery savings for the new and old trees, followed by their retirement thresholds.
h, L, q_{j}, R | Published internal node key pairs, used path levels, recipient nodes at level j, and total recipient nodes across levels, respectively.
B_{core}, h_{d}(n), B_{healthy}(d,n) | Modeled key and KEM bytes, rounded tree height, and key and KEM bytes for a fully populated tree, respectively.
B_{first}, B_{old}, B_{new}, Q | First transition cost, old and new reference costs per update, and required number of later updates, respectively. Costs are in bytes.
s, t, p_{s}(t), E[c_{s}(t)] | Subtree size, number of member updates, probability of at least one update in the subtree, and expected delivery cost in node keys, respectively.

## Secret derivation and key encapsulation

KDF and KDFExpand denote two roles in our equations. KDF combines the shared secrets from encapsulation with the other inputs in Equation (3) into one hybrid shared secret. KDFExpand takes a secret already available to the member and uses a label and context to produce the bytes needed for a specified purpose, such as a node secret, a parent path secret, or the key and nonce used for encryption.


Previously the text began immediately with this recipient-node clause.

> For a recipient node v, classical encapsulation

Added immediately before it

> The committer derives the new path secrets and public keys before assembling the update path. For each updated level, it selects the recipient nodes that cover the intended members and encapsulates using their existing public keys. It combines the resulting shared secrets to derive the symmetric key and nonce, then encrypts the path secret.

> The Commit carries the fresh public keys for the updated path and, for each selected recipient node, the classical KEM ciphertext, the post-quantum ciphertext material, and the encrypted path secret. In the multi-recipient case, the committer includes the common post-quantum ciphertext component once per used level and the remaining component for each recipient node.

Before

> We propose increasing arity only after the group remains sufficiently large and an estimated saving exceeds a margin.

After

> We propose increasing arity once the group has remained large enough and the projected net communication savings exceed a chosen minimum.

Before

> Its illustrative settings require at least 128 members for five epochs for a 2-to-4 transition, and at least 2,048 members for ten epochs for a 4-to-8 transition.

After

> The illustrative policy requires at least 128 members for five epochs to change the arity from two to four, and at least 2,048 members for ten epochs to change it from four to eight.

Before

> Let q_e be a forecast number of future commits, B_d and B_dprime their modeled steady costs, B_tr the charged transition cost, and Δ a safety margin. The proposed economic condition is

After

> Let q_e be the forecast number of future Commits with an update path. For current arity d, B_d is the modeled communication cost in bytes per update once the current tree is fully populated. For target arity d′, B_dprime is the corresponding cost for the fully populated target tree. Let B_tr be the transition cost charged to the comparison. The threshold Δ is the minimum net saving in bytes that the group requires before it starts a transition. The migration condition is

Before

> The forecast horizon and the safety margin require workload-specific justification before this rule can be treated as an operational recommendation.

After

> The choice of forecast horizon and minimum net savings threshold depends on the expected workload.

Before

> Table 2 evaluates

After

> Table 3 evaluates

Before

> Table 3 evaluates Equations

After

> Table 4 evaluates Equations

Table 2 is the new notation table. The two numerical tables are now Tables 3 and 4, and their in-text references follow the new numbers. Verified the 14 existing displayed equations and the data in the prior tables against the previous Ver6. Inspected the 14-page PDF, including the notation table’s repeated header on its second page. Highlights are cumulative for Ver6 relative to Ver5.

Current SHA-256 fingerprints

- paper/paper.docx  cb0dd9291744500efd442a7f4b9fc28c296be71dd04f874aca6a72a531919202
- paper/publication_work/paper.md  af8a8143721c726f76300fa6ef05f696a6d11f9bb67f27202d1437d912c22ab4
- paper/paper.pdf  2bf59c653ea3fdee13816bf6c2deb31ecc1650f989ed8b89a4761ead5c6be67b
- paper/ParsaniaPaper-Ver6.pdf  a50b755ce1550849219f3025052e2d7d885a31be92326350edabd3257807b983

## 2026-12-10 — Ver7 review, first photograph of Section 3.2

Installed `humanize-academic` from https://github.com/AloneMaster7/Humanize_Academic_Writing (source commit `edebbe348b1e8508f8b00e7dc60104b61a43cfa7`) before starting the round. The user asked for each professor comment, the previous text, and the exact revision in chat. Used Humanize Academic Writing and checked the PDF and Word source.

The photograph shows page 5 of an earlier draft. Ver6 already explained the purpose of `Encode(pk_v^C)` in two sentences, removed the crossed-out ciphertext sentence, and identified the conditional C2PRI result as Section 2.4. The comparison and new yellow highlights use the committed Ver6 text.

Professor’s handwritten points, paraphrased

- In Equations (1) and (2), explain the comma and the double bar.
- Delete the crossed-out sentence about the choice of KDF and byte encodings.
- Use “post-quantum encapsulation” and explain what the cited mKyber symbol `v_i` represents.
- Explain the purpose of “HybridTreeKEM-Node” and the meaning of the group identifier.
- Explain the meaning of “delivery context” in the sentence after Equation (3).

Defined the group identifier from the GroupContext in RFC 9420 [1] and checked the per-recipient mKyber component in Alwen et al. [2]. The final paragraph of Section 3.2 still records the outstanding implementation and encoding choices. The conditional C2PRI result and the caveat about the combiner’s other assumptions were preserved.

Exact Ver6 and Ver7 source spans

Before

> node identity. The node secret is computed as follows:

After

> node identity. The application assigns the group identifier to distinguish this MLS group from other groups [1]. In these equations, a comma separates function arguments, and || concatenates byte strings. The node secret is computed as follows:

Before

> The choice of KDF and the byte encodings remain to be specified.

After

Sentence deleted.

Before

> . The post-quantum component yields ss_v^PQ and recipient ciphertext material. In the multi-recipient case, a path level uses a shared mKyber component u_j and recipient components w_(j,v). The latter notation avoids confusing the recipient node v with the original mKyber ciphertext symbol v_i. Every key

After

> . The post-quantum encapsulation yields ss_v^PQ and the ciphertext components needed by the recipient. At path level j, the mKyber ciphertext has a common component u_j and a component w_(j,v) for each recipient node v. Alwen et al. denote this per-recipient component by v_i, where i is the recipient’s index in the encapsulation batch [2]. Every key

Before

> Here label_v binds the string “HybridTreeKEM-Node” to the group identifier, epoch, tree version, arity, and recipient-node index.

After

> The label label_v combines the fixed string “HybridTreeKEM-Node” with the group identifier, epoch number, tree version, arity, and recipient-node index. The fixed string identifies this KDF call as the hybrid key derivation for a recipient node.

Before

> The delivery context must still bind the intended recipient and be authenticated as protocol data.

After

> The protocol must authenticate the ciphertexts together with the information identifying the intended recipient node, group, and transition state.

Verification

- Updated four Word paragraphs in Section 3.2 and synchronized the Markdown source, Word document, and clean PDF.
- All 14 displayed equations, tables, and other Word paragraphs match the baseline.
- Ver7 has the same 14 pages and text as the clean PDF. The 17 yellow annotations are on pages 6 and 7, which were rendered and visually inspected. The 11 bibliography links retain their destinations.
- Verified the hashes of frozen Ver1 through Ver6.

## 2026-12-10 — Ver7 review, second photograph of Section 4.1

The second photo is `C:/Users/parsa/Downloads/photo_31693811236_x.jpg`. It shows an earlier draft of Section 4.1. Ver6 already defined the two arities and costs separately and used “threshold” for Δ. The remaining annotations are summarized below.

- Define the transition cost and use consistent terminology instead of “setup cost” or “safety margin.” The professor crossed out the unresolved cost-convention discussion. Equation (6) now charges the extra bytes of the first migration Commit compared with an ordinary old-tree update, following the first-position comparison already used in Equation (13). The forecast covers subsequent Commits with an update path. Table 2 uses the same cost definition.
- Explain blank internal nodes, identify when an old node is suitable, and remove “two scalar cost totals.” The new wording specifies initial key availability, the committer’s updated path, eligibility of old keys, and leaf fallback for uncovered members.
- Explain what “bind them to the next accepted group state” means in Algorithm 1 and which participant performs each action. The steps describe the authenticated Commit fields, what the committer encrypts and sends, and what recipients recover and verify.
- Replace the vague “migration lifecycle” lead-in and make Figure 1 an actual example. The example uses member 1 as the committer, with the old-tree keys assumed eligible. It identifies exactly what is sent and which recipients can recover which secrets. The old nodes provide public keys for encryption by member 1. The updated figure shows those keys, the nodes with new keys, and the branch whose new internal node has no key pair.

Exact source changes relative to the preceding Ver7 draft

Before

> charged transition cost

After

> extra cost of the transition Commit

Before

> be the forecast number of future Commits with an update path.

After

> be the forecast number of Commits with an update path after the transition Commit.

Before

> be the transition cost charged to the comparison.

After

> be the extra communication cost in bytes of the transition Commit compared with an ordinary update in the old tree.

Before

> The cost convention must specify whether B_tr means total transition cost or only excess over staying in the old tree. Mixing the conventions changes the trigger. The group-size condition alone is insufficient: a group that soon shrinks or stops updating may never recover the setup cost.

After

> If the group shrinks or makes fewer updates than forecast, the realized savings may fall short of the extra communication cost of the transition Commit.

Before

> On accepting a transition commit, members agree on the target arity, tree version, leaf mapping, and transition state. The new internal nodes begin blank; the initiating commit materializes its direct path. For every recipient subset needing a particular new-tree path secret, delivery first uses eligible new-tree nodes, then suitable nodes of the old tree, and finally individual current leaves. The choice operates over subsets, not as a global minimum between two scalar cost totals.

After

> The committer includes the target arity, new tree version, and assignment of members to leaves in the authenticated Commit. The new internal nodes initially have no key pairs. The first Commit establishes keys for the internal nodes on the committer’s path to the root. For each path secret, the committer first selects eligible new-tree nodes for the intended recipients. For recipients still uncovered, it may use an old-tree node with authenticated public keys. Every current member the node covers must still need the secret and hold the matching private keys. No removed member may know those keys. It uses individual leaf public keys for any recipients still uncovered.

Before

> 1. Check the authenticated current state, policy conditions, and absence of another active transition.

After

> 1. The committer verifies the current authenticated group state and checks that the migration conditions hold and no transition is active.

Before

> 2. Fix the target arity and identity-to-leaf mapping; bind them to the next accepted group state.

After

> 2. The committer selects the target arity and assigns each member to a leaf in the new tree. It includes the arity, tree version, and leaf mapping in the authenticated Commit.

Before

> 3. Initialize the new tree and derive fresh secrets on the committer's new direct path.

After

> 3. The committer initializes the new tree and generates fresh keys for its leaf. It samples the first path secret and derives the remaining path secrets and node keys up to the root.

Before

> 4. Partition each intended recipient set using eligible new nodes, suitable nodes of the old tree, then current leaves.

After

> 4. For each path secret, the committer covers the intended recipients with eligible new-tree nodes, then eligible old-tree nodes, then individual leaves.

Before

> 5. Encapsulate per nonempty level and encrypt each required path secret under the hybrid construction.

After

> 5. At each level with recipients, the committer encapsulates using the selected public keys and encrypts the path secret for each selected node. It broadcasts these ciphertexts and the fresh public keys in the authenticated Commit.

Before

> 6. Authenticate and process the commit; reject inconsistent versions, mappings, recipients, or derivations.

After

> 6. Recipients verify the Commit and its transition data. Each recovers its path secret and checks that the public keys it derives match those in the Commit before accepting the new tree.

Before

> 7. Continue deriving commit secrets from the new tree and reevaluate delivery costs after accepted changes.

After

> 7. Members derive the commit secret from the new root path secret and reevaluate delivery costs after each accepted change.

Before

> Algorithm 1 summarizes the migration lifecycle at the design level. The precise cryptographic encodings remain to be specified. Figure 1 shows how the committer can use an old tree key to encrypt a path secret for the new root. Members use that path secret to derive the commit secret.

After

> Figure 1 shows a transition with eight existing members and eligible old-tree keys. Member 1 is the committer. It samples a path secret for node A and derives the new root path secret from it. The Commit carries the target arity, tree version, leaf mapping, and fresh public keys for leaf 1, A, and the new root. It also carries the KEM ciphertexts and encrypted path secrets for the selected recipients.
>
> For members 2–4, member 1 encrypts A’s path secret twice using the hybrid construction in Section 3.2. It uses member 2’s leaf public keys for one copy and the public keys of the old node covering members 3–4 for the other. Members 2–4 recover A’s secret using the matching private keys and derive the new root path secret.
>
> The new internal node above members 5–8 has no key pair. Member 1 uses the public keys of the old node R to encrypt the new root path secret once for those four members. They recover it with R’s private keys. All eight members use the new root path secret to derive the commit secret.

Before

> Old tree delivery during lazy migration. For eight members, the new four-ary structure has a populated left path and a blank right internal node. An eligible old node covering members 5–8 can deliver the new root path secret. Members derive the commit secret from the path secret at the new root.

After

> Transition Commit from member 1. The left panel marks the existing keys used to encrypt path secrets. The right panel marks the nodes with fresh keys after the Commit and shows only branches containing members.

Verification

- Updated Figure 1 in the Word manuscript and its vector, PNG, and builder sources. Synchronized the Word, Markdown, clean PDF, and highlighted Ver7.
- Verified all 14 displayed equations, the numerical table entries, and all 11 bibliography links. Inspected pages 5–14 after reflow. The clean and highlighted PDFs both have 14 pages and identical text.
- Highlights are cumulative against frozen Ver6. Ver7 contains 60 yellow annotations on pages 5–8, covering only the first two photos in this round.
- Verified the hashes of frozen Ver1 through Ver6.

## 2026-12-10 — Ver7 review, third photograph of Sections 4.2 and 4.3

The photo shows an earlier draft of the remainder of Section 4. The handwritten comments ask for a more precise account of migration, a reason for Equation (7), explicit public-key eligibility and membership terminology, a clearer Section 4.3 heading, definitions of the delivery counts, and a plain-language explanation of both fractions in Equation (8). The annotations on Equation (9) ask what is retired and what “it” refers to in the threshold paragraph.

- Connected Equation (7) to recipient selection in Algorithm 1. Defined M(v) in terms of current members, so the sets refer to the same identities across the two trees. Explained complete, nonoverlapping coverage and kept the separate checks on public keys and private-key knowledge.
- Replaced “safe descendants,” “leaf delivery,” “authenticated mapping,” and “obsolete secrets” with concrete actions. Added a removal example using member 5 and old node R from Figure 1. The join paragraph distinguishes the Welcome message used in MLS [1] from the remaining migration-specific design work.
- Replaced the vague discussion of aggregation and maturity in Section 4.2 with a link to the delivery comparison, and revised the final step of Algorithm 1 to explain how later Commits fill blank nodes and when Section 4.3 applies.
- Renamed Section 4.3 “When to discard the old tree.” Defined the four counts for the same recipient set. For members 5–8 in Figure 1, the counts in leaf-only, fully populated target, current new, and old trees are 4, 1, 4, and 1, respectively. Equation (8) therefore gives 0 for the new tree and 1 for the old tree.
- Made “discard old tree” the action in Equation (9) and replaced “it proposes” with an explicit reference to the rule. Preserved the inequalities and threshold values. Replaced “unmodified ratios on the stated domain” with an explanation of how a value can exceed one or the denominator can be zero. A group-wide policy for combining results across recipient sets remains a design choice.

Exact source changes relative to the preceding Ver7 draft

Before

> Members derive the commit secret from the new root path secret and reevaluate delivery costs after each accepted change.

After

> Members derive the commit secret from the new root path secret. Later Commits can establish keys at previously blank nodes on the paths they update. Members use the rule in Section 4.3 to decide when to discard the old tree.

Before

> 4. For each path secret, the committer covers the intended recipients with eligible new-tree nodes, then eligible old-tree nodes, then individual leaves.

After

> 4. For each path secret, the committer covers the intended recipients with eligible new-tree nodes, then eligible old-tree nodes, then individual leaves. The committer checks that the selected nodes satisfy Equation (7).

Before

> current leaves covered by node

After

> current members covered by node

Before

> Let S be the authorized recipient set for one delivery, and M(v) the set of current leaves associated with a selected node. A cover C must satisfy

After

> For each path secret in Algorithm 1, let S be the set of members who should receive it. For a node v, M(v) is the set of current members whose leaves are at or below that node in its tree. Let C be the set of nodes selected for encryption. The selected nodes must satisfy Equation (7).

Before

> Equation (7) is a set-cover condition, not a complete security predicate. Each selected node must also have a usable authenticated key, and the recipients represented by it must possess the corresponding private state. Most importantly, a removed member that previously knew that key must not retain access to newly delivered secrets through it. Eligibility therefore depends on historical knowledge of the key, not merely the present labels below its node.

After

> Equation (7) requires every intended member to be covered by exactly one selected node. Every selected node must cover only intended members. The committer also checks that the public keys are authenticated, that the recipients hold the matching private keys, and that no removed member previously held those private keys.

Before

> A removal invalidates affected path keys in both retained structures before selecting recipients for the next secret. Invalidated old nodes must be decomposed into safe descendants or replaced by current leaf delivery. New members conceptually join only the new tree and receive their initial state through a Welcome mechanism; they cannot be assumed to know old internal keys. This join behavior is a design requirement. A complete treatment must define how the authenticated mapping changes and how a new member obtains consistent state without receiving obsolete secrets.

After

> Before encrypting a fresh path secret, the committer excludes keys from either tree if a removed member previously held the matching private keys. For a node whose keys are excluded, the committer checks whether nodes below it have eligible keys for the remaining recipients. If no such node covers a recipient, the committer encrypts separately using that member’s current leaf public keys. For example, if member 5 in Figure 1 is removed after holding R’s private keys, the committer can use member 6’s leaf keys and the old node covering members 7–8, provided those keys remain eligible.
>
> During migration, a joining member is assigned a leaf in the new tree. The member receives its initial group state through a Welcome message, as in MLS [1]. The migration design still needs to specify how members authenticate changes to the new tree’s assignment of members to leaves and how a Welcome initializes a joining member while withholding secrets from the old tree.

Before

> Removing leaves can make an apparently mature tree less useful for the next committer. Updating one branch also does not populate every other branch. Migration progress should be assessed using the recipient sets actually under consideration, with an explicit aggregation convention if a group-wide statistic is desired. Node counts alone do not determine delivery cost.

After

> A later Commit establishes keys along its committer’s path in the new tree. Other branches can still lack usable keys. Section 4.3 compares the number of encryptions required by each tree for the same intended recipients.

Before

> ## Cost normalized retirement

After

> ## When to discard the old tree

Before

> For the same target set, let C_leaf count leaf-only delivery endpoints, C_ideal count endpoints in the chosen fully populated reference, and C_new and C_old count delivery using the new and old structures separately. When C_leaf is strictly larger than C_ideal, define

After

> For one path secret, use the same recipient set S in all four counts. Let C_leaf be the number of encryptions when the committer encrypts separately for each member in S. Let C_ideal be the fewest encryptions the fully populated target tree would need for S, using the same leaf assignment and assuming all internal keys are usable. Let C_new and C_old be the fewest encryptions needed to reach S using eligible internal keys from the current new tree and the retained old tree, respectively. In either tree, the committer can use current leaf keys where needed. When leaf-only delivery requires more encryptions than the fully populated target tree, the savings ratios are

Before

> The retirement rule is

After

> Each numerator is the number of encryptions that the corresponding tree saves compared with leaf-only delivery. The denominator is the number that the fully populated target tree would save. A value of zero means the tree saves no encryptions. A value of one means it saves as many as the fully populated target tree would.
>
> In Figure 1, sending the root path secret separately to members 5–8 requires four encryptions. A usable key for their new parent would reduce this to one. The new parent has no key, so using the new tree still requires four encryptions. Delivery through old node R requires one. The new tree saves zero encryptions and the old tree saves three. For these recipients, H_new = 0 and H_old = 1. This comparison favors keeping the old tree.
>
> The rule permits members to discard the old tree when either inequality in Equation (9) holds.

Before

> @eq retire ⇐ (H_{new} ≥ theta_{new}) ∨ (H_{old} < theta_{old})

After

> @eq discard old tree ⇐ (H_{new} ≥ theta_{new}) ∨ (H_{old} < theta_{old})

Before

> For 2-to-4 migration it proposes theta_new = 0.70 and theta_old = 0.50; for 4-to-8 migration the new-tree threshold becomes 0.80. The disjunction permits retirement either because the new tree is sufficiently useful or because the old tree provides too little communication saving. It does not require both conditions.

After

> For a move from arity two to four, the rule uses illustrative thresholds of θ_new = 0.70 and θ_old = 0.50. For a move from four to eight, the new-tree threshold rises to 0.80. The rule permits discarding the old tree when the new tree saves enough encryptions or the old tree saves too few.

Before

> These ratios measure communication savings. Their range is not automatically [0,1]: for example, delivery through the old tree at a lower cost than the selected ideal new-tree reference produces H_old greater than one. Equal leaf and ideal costs make the denominator zero. A complete policy must define what happens for zero denominators and out-of-range values. Equation (8) defines unmodified ratios on the stated domain, and Equation (9) specifies the retirement condition.

After

> If the old tree needs fewer encryptions than the fully populated target tree, H_old exceeds one. If leaf-only delivery and the fully populated target tree require the same number of encryptions, the denominator in Equation (8) is zero. An operational policy still needs to specify how to handle these cases and how to combine results across recipient sets for a decision about the whole group.

Before

> Retirement must be an authenticated state change accepted consistently by remaining members, followed by removal of the retained old-key envelope. Cost authorization alone cannot perform this change. Nor does local erasure delete copies obtained by an adversary. The illustrative update windows are planning heuristics and do not establish a fixed number of commits for either retirement or security recovery.

After

> Once members accept an authenticated change to discard the old tree, they erase its retained private keys. An adversary that copied an old private key may still hold it after erasure. The example update windows in Section 4.1 govern when migration can begin. The time to retirement depends on subsequent delivery costs, and recovery after a compromise also depends on which private keys the adversary holds.

Verification

- Synchronized the Word, Markdown, clean PDF, and highlighted Ver7. Inspected pages 5 and 8–14 after reflow.
- Verified all 14 equations, with only the action label in Equation (9) revised. The numerical tables, threshold values, artwork, and 11 bibliography links were preserved.
- The two PDFs have identical text and 14 pages. Ver7 contains 129 yellow annotations on pages 5–10 for the three photographs, measured against Ver6.
- Verified the hashes of frozen Ver1 through Ver6.

## 2026-12-10 — Ver7 review, fourth photograph of Section 5

The fourth photo is `C:/Users/parsa/Downloads/photo_31693844061_x.jpg`. It shows Section 5 on page 8 of an earlier draft. The handwritten comments question the headings, the unnamed ciphertext property, the proof terminology, the discussion of KEMs and signatures, and what the analysis actually concludes about forward secrecy. The professor crossed out the extra paragraph in Section 5.2 and asked which previous key-schedule inputs are needed in Section 5.3.

- Removed “Conditional” and “obligations” from the marked headings. Named and explained ciphertext second-preimage resistance. Linked it to the X-Wing proof approach after Equation (3) and the existing per-recipient mKyber argument in Section 2.4. The rest of the combiner’s assumptions still have to be justified.
- Replaced “computational proof for the composed migration protocol” with “formal security proof for the proposed migration mechanism.” The proof remains open.
- Explained the two functions. The hybrid KEM supplies the key material for path-secret encryption. The Commit’s MLS signature authenticates its sender.
- Stated that forward secrecy during migration remains unproven. Explained the risk posed by later compromise of the retained private keys needed by both KEM components, and the difference between recovering a path secret and recovering the past epoch’s message keys. Removed the crossed-out paragraph about key lifetimes and secure erasure.
- Named the preceding epoch’s init secret, the new group context, and any pre-shared key material used for the new epoch. The Section 5.3 example now states how exposure can reach the entire group for that epoch, under those conditions.

Source checks

- RFC 9420 on authentication, forward secrecy, and the key-schedule inputs after a Commit: https://www.rfc-editor.org/rfc/rfc9420.html#section-16.5, https://www.rfc-editor.org/rfc/rfc9420.html#section-16.6, and https://www.rfc-editor.org/rfc/rfc9420.html#section-12.4.2.
- X-Wing Definition 7 and Theorem 1: https://files.research.cloudflare.com/publication/Barbosa2024.pdf#page=9.
- Alwen et al., Algorithm 9 for mKyber decapsulation: https://csrc.nist.gov/csrc/media/Events/2024/fifth-pqc-standardization-conference/documents/papers/how-multi-recipient-kems.pdf#page=6.

Exact source changes relative to the preceding Ver7 draft

Before

> # Conditional security analysis

After

> # Security analysis

Before

> ## Confidentiality and authentication obligations

After

> ## Confidentiality and authentication

Before

> The intended hybrid property is that path-secret confidentiality survives failure of one key-establishment component. Published KEM and combiner theorems provide the relevant primitive guarantees, including the FO ciphertext-resistance result discussed in Section 2.4 [8, 9, 12]. As discussed after Equation (3), a proof following this approach must establish the required ciphertext property for the chosen mKyber decapsulation and check the combiner’s assumptions for the KDF, encapsulations, and encodings. Correct authenticated encryption, authenticated public keys, and independent component randomness are additional obligations. A complete computational proof for the composed migration protocol remains to be supplied.

After

> The hybrid construction aims to keep path secrets confidential when at least one KEM remains secure and the combiner’s security assumptions hold [8]. The X-Wing proof approach discussed after Equation (3) requires ciphertext second-preimage resistance (C2PRI) [9]. For a fixed recipient, C2PRI means that finding a different ciphertext that decapsulates to the same shared key as a given honestly generated ciphertext is computationally infeasible, even with the recipient’s private key. Section 2.4 uses the mKyber decapsulation procedure in [2] to argue for this property under the assumption that the final KDF is collision resistant. Applying this approach to Equation (3) still requires checking the combiner’s other assumptions, including independent randomness for the two encapsulations. A formal security proof for the proposed migration mechanism remains open.

Before

> The hybrid encapsulation design does not itself specify a post-quantum replacement for classical signatures. A post-quantum confidentiality aspiration therefore must not be described as full protection against an active quantum adversary capable of forging the retained classical signatures. In particular, the design must distinguish a passive adversary recording traffic for later decryption from an attacker that can already impersonate members. Credential compromise and credential recovery also require their own model.

After

> The hybrid KEM supplies the key material for encrypting the path secret. MLS uses a digital signature to authenticate the sender of a Commit [1]. The analysis of hybrid key establishment assumes that Commit authentication remains secure.

Before

> Forward secrecy requires protection of earlier traffic after later state compromise. One-way path derivation and erasure of obsolete state support this goal only under an appropriate key-evolution argument. Retaining the old tree deliberately extends the lifetime of some old private keys. A later compromise of a retained key may expose recorded migration ciphertexts addressed to that key. Whether those recovered path secrets expose a particular earlier epoch additionally depends on the key-schedule state available to the adversary. Retention therefore changes the relevant exposure window and cannot be dismissed as a harmless storage optimization.

After

> Forward secrecy during migration remains unproven. In MLS, deleting old ratchet-tree private keys helps protect earlier epochs after a later compromise [1]. During migration, some of these keys remain usable. If an attacker records a migration Commit and later obtains the retained keys needed to decapsulate both KEM components, the attacker can recover the path secret encrypted for that node. Deriving that epoch’s message keys also requires the MLS key-schedule inputs listed in Section 5.3.

Before

> A complete protocol needs explicit key lifetimes and a record of which key generations were available to which members. It must invalidate removed-member knowledge, erase superseded state when no longer needed, and reject reuse of a retired version. Removing retained state does not establish that no earlier copies exist. The available evidence does not provide a general secure-erasure theorem.

After

Paragraph deleted.

Before

> Consider an attacker who copied a private key from the old tree and the secrets needed from the preceding epoch. If a later commit still encrypts a useful new-tree path secret to that old key, the attacker can recover it and derive upward to the new root. With the necessary previous key-schedule inputs, the attacker can continue deriving the group’s secrets for subsequent epochs. The disclosure is not confined to the leaves below that old node: the recovered root contribution affects the group's common secret.

After

> Consider an attacker who knows a retained old-tree node’s classical and post-quantum private keys. If a later Commit encrypts a fresh path secret to that node, the attacker can recover the path secret and derive the new root path secret and the commit secret from it. In MLS, deriving the new epoch’s secrets also uses the init secret from the preceding epoch, the new group context, and any pre-shared key material used for the new epoch [1]. If the attacker also has these inputs, it can derive the keys that protect messages for the whole group in that epoch.

Verification

- Synchronized the Word, Markdown, clean PDF, and highlighted Ver7. Inspected pages 10 and 11 after reflow.
- Verified that all 14 displayed equations, tables, figure, paragraphs outside the seven edits, and 11 bibliography links match the preceding Ver7 draft.
- The two PDFs have identical text and 14 pages. Ver7 contains 154 yellow annotations on pages 5–10, corresponding to the first four photographs in this review round.
- Verified the hashes of frozen Ver1 through Ver6.

## 2026-12-10 — Ver7 review, fifth photograph of Section 5.3

The fifth photo is `C:/Users/parsa/Downloads/photo_31693850572_x.jpg`. The professor circled the last paragraph of Section 5.3 and asked what the efficiency measures `H_new` and `H_old` had to do with the security discussion. The accompanying note asks for the paragraph to be deleted.

Before

> Neither H_new nor H_old measures adversarial knowledge. A high H_new can coexist with one unsafe retained route, and a low H_old says little about the confidentiality of the routes still used. A security-driven retirement policy would need additional freshness and knowledge conditions. Without assumptions about update scheduling, honest entropy injection, and elimination of compromised routes, no finite bound on post-compromise recovery follows from the proposed cost thresholds.

After

The paragraph was deleted. Section 5.3 now ends with the conditions for post-compromise recovery. Section 4.3 contains the delivery-efficiency comparison and the example for both ratios.

Verification

- Synchronized Word, Markdown, the clean PDF, and highlighted Ver7. Verified that the deletion is the only manuscript text change in this pass.
- Inspected pages 11–14 after reflow. Both PDFs have 14 pages and identical text. Verified all equations, tables, figure, and 11 bibliography links.
- The deleted paragraph has no replacement text to highlight. The 154 existing yellow annotations remain on pages 5–10.
- Verified the hashes of frozen Ver1 through Ver6.

## 2026-12-10 — Ver7 review, structural revision of Sections 3 and 4

The professor said that Section 3 did not explain TreeKEM sufficiently, that Section 4 did not explain the proposed mechanism, and that individually correct sentences sometimes lacked a logical connection to the surrounding discussion. Treated this as a request to reorganize and explain Sections 3 and 4. Used Humanize Academic Writing for the prose and checked the illustrative standard TreeKEM update against RFC 9420 [1].

### Section 3

- Before, Section 3 opened by listing variables, state, and assumptions. It presented the notation table before the construction. The new opening starts with a four-member binary TreeKEM update and shows which path secret each recipient receives, what it can derive, and how all members reach the same commit secret. The example is illustrative and was checked against RFC 9420 Sections 7.4 and 7.5: https://www.rfc-editor.org/rfc/rfc9420.html#section-7.5.
- Section 3.2 now follows the actions of one update: derive the path and node secrets, generate node keys, select existing recipient keys, encapsulate, derive the encryption key and nonce, construct the Commit, and recover the secret on the receiving side. It distinguishes the updated node from the recipient node and retains the KDF, mKyber notation, and conditional C2PRI explanations. The security discussion points to Section 2.4 for the decapsulation argument and Section 5 for the remaining proof assumptions. The mKyber algorithm reference is https://csrc.nist.gov/csrc/media/Events/2024/fifth-pqc-standardization-conference/documents/papers/how-multi-recipient-kems.pdf#page=6.
- Moved member state, assumptions, and the notation table after the walkthrough. The scope paragraph links the attack assumptions to Section 5 and retains the implementation choices still needed for a complete specification.

### Section 4

- Before, the section opened with the size thresholds and Equation (6). The new section explains the roles of the old and new trees, shows the first transition Commit and Figure 1, and follows with Algorithm 1. The economic trigger and Equation (6) follow the example. There is one group and one sequence of epochs throughout.
- Algorithm 1 names the recipients at each updated internal node and makes the order of delivery keys explicit: eligible internal new-tree keys, eligible internal old-tree keys, then current leaf keys. It connects the coverage check to Equation (7). The eight-member example identifies the two deliveries of node A's secret and the single delivery of the root secret via old node R.
- Section 4.2 connects recipient coverage to membership changes and retains the removal and Welcome examples. Section 4.3 connects the per-delivery counts to old-tree retirement and to the analysis of retained keys in Section 5. A group-wide policy for combining delivery comparisons and handling exceptional values remains open.

The full before and after text is saved as `sections-before.md` and `sections-after.md` under `C:/Users/parsa/.codex/visualizations/2026/10/26/01a17952-bf2d-7ac0-a361-16b434269801/review-round-7-2026-12-10/sections-3-4/`.

Verification

- Reorganized Sections 3 and 4 in Word and Markdown and synchronized the clean and highlighted PDFs. Verified all 14 displayed equations at the Word XML level, all table contents, Figure 1, the thresholds, all paragraphs outside the two sections, and 11 bibliography links.
- Inspected pages 4–14 after reflow. The clean and highlighted PDFs have identical text and 14 pages. The 235 yellow annotations on pages 4–10 represent this review round against Ver6.
- Verified the hashes of frozen Ver1 through Ver6.

## 2026-12-12 — Ver7 review, Algorithm 1 as pseudocode

The user requested pseudocode for Algorithm 1 and a step-by-step explanation in the body. Updated only the algorithm passage in Section 4.1. The seven prose paragraphs retain the same numbering as the pseudocode. They explain the migration check, target-tree setup, path derivation, recipient selection, encryption and broadcast, local recipient verification, and epoch advancement. The pseudocode makes the selection order explicit and uses only uncovered recipients at each fallback. Equations (6) and (7), the role of Section 3.2, and the retirement rule retain their meanings.

Before

> @algorithm Starting and advancing a migration
> 1. The committer verifies the current authenticated group state and checks the migration conditions and that no transition is active.
> 2. It assigns members to leaves in the target tree and includes the target arity, new tree version, and leaf assignment in the authenticated Commit.
> 3. It generates fresh keys for its leaf, samples the first path secret, and derives the path secrets and node keys up to the new root.
> 4. At each updated internal node, it selects recipients in the child subtrees outside its branch. It covers them with eligible internal keys from the new tree, then eligible internal keys from the old tree, then individual leaf keys. The selected nodes must satisfy Equation (7).
> 5. It encrypts the path secret for each selected node as in Section 3.2 and broadcasts the KEM ciphertexts, encrypted path secrets, and fresh public keys in the authenticated Commit.
> 6. Recipients verify the Commit and transition information. Each recovers its path secret, derives the keys up to the new root, and checks its derived public keys against those in the Commit before accepting the new tree.
> 7. Members derive the commit secret from the new root path secret. Later Commits can establish keys at other internal nodes. Members use Section 4.3 to decide when to discard the old tree.

After

Algorithm 1 gives the steps for the first transition Commit. Steps 1–5 are performed by the committer. Step 6 is performed locally by each recipient, and Step 7 describes how members advance the epoch.

Step 1 checks whether migration can start. The committer verifies the current group state, checks that no transition is active, and applies the group-size and savings conditions described below.

Step 2 prepares the target tree. The committer assigns current members to its leaves and records the target arity, tree version, and leaf assignment for the Commit. It keeps the old tree available for delivery. Internal nodes in the target tree start without keys.

Step 3 prepares the update path. The committer generates fresh leaf keys and samples the first path secret. It then derives the remaining path secrets and node keys up to the new root as described in Section 3.2.

Step 4 selects the delivery keys for each path secret. The committer first tries eligible internal nodes in the new tree. For recipients still uncovered it uses eligible internal nodes in the old tree, then individual leaf keys. Each selection covers only recipients still waiting for the secret. Together the selected nodes must satisfy Equation (7).

Step 5 encrypts and sends the update. The committer uses the hybrid construction in Section 3.2 to encrypt the path secret for each selected node. The authenticated Commit carries the transition information, the fresh public keys, the KEM ciphertexts, and the encrypted path secrets.

Step 6 verifies the received update. The recipient checks the Commit and reconstructs the target tree from its authenticated transition information. It opens its encrypted path secret and derives the keys from that point to the new root. It rejects the update if verification or decryption fails or the derived public keys disagree with those announced in the Commit.

Step 7 advances the epoch. The committer already has the root path secret from Step 3, and each recipient has derived it in Step 6. Members derive the commit secret from it and use that secret in the MLS key schedule. Later Commits can establish keys at previously blank nodes. Section 4.3 gives the rule for discarding the retained tree.

@algorithm Starting and advancing a migration
```text
Input  G (current group state), c (committer), dTarget (target arity)
Output Authenticated transition Commit and accepted next epoch

1  if not VerifyGroupState(G) or TransitionActive(G)
       or not MigrationCondition(G, dTarget): stop
2  T_old ← CurrentTree(G)
   T_new, version, mapping ← PrepareTargetTree(G, dTarget)
3  path, pathSecrets, publicKeys ← UpdatePath(T_new, c)
   rootSecret ← pathSecrets[Root(T_new)]
4  for each updated internal node x in path:
       S ← MembersInOtherChildSubtrees(T_new, x, c)
       C ← EligibleInternalNodes(T_new, S)
       C ← C ∪ EligibleInternalNodes(T_old, S ∖ Covered(C))
       C ← C ∪ CurrentLeaves(S ∖ Covered(C))
       require C satisfies Equation (7)
5      delivery[x] ← EncryptPathSecret(pathSecrets[x], C)
   msg ← AuthenticateCommit(G, dTarget, version, mapping,
                            publicKeys, delivery)
   broadcast msg
6  on receipt of msg by a recipient:
       require VerifyCommitAndTransition(G, msg)
       T_new ← ReconstructTargetTree(G, msg)
       x, s ← OpenPathSecretOrReject(msg, heldPrivateKeys)
       rootSecret, nodeKeys ← DeriveToRoot(T_new, x, s)
       require PublicKeys(nodeKeys) match announced keys
7  for the committer and each recipient with a verified update:
       commitSecret ← DeriveCommitSecret(rootSecret)
       retain CurrentTree(G) for eligible delivery
       AcceptNewTreeAndAdvanceEpoch(T_new, commitSecret)
```


Verification

- Updated the Word and Markdown manuscript, clean PDF, highlighted Ver7, and builder support for the fenced pseudocode. Tested that the builder includes the complete block and preserves its indentation.
- Verified that the other Word paragraphs, equations, tables, figure, and prior review PDFs retain their content. The new prose is on pages 8–9 and the complete pseudocode is on page 9.
- The clean and highlighted PDFs both have 15 pages and identical text. Ver7 has 273 annotations marking the review round relative to Ver6 and retains the 11 bibliography links.
