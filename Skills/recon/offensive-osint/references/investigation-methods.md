# Investigation methods

*Reference for `offensive-osint`: method content for investigations (operator OpSec, decentralized social platforms, L2 tracing, chronolocation, threat-actor workflow). Merged from the former offensive-osint-methodology skill.*

## Operator OpSec


> Operator task. The human investigator sets up and runs research accounts; an AI agent never creates accounts, personas or phone numbers, and never posts or messages people. Person-level OSINT needs a written red-team or social-engineering scope: on a bug bounty, research only the organization's assets.

- Fake account that cannot be linked to you
- Build a posting history (post stuff, etc.)
- Resources
  - [Effective Sock Puppets](https://medium.com/@unseeable06/creating-an-effective-sock-puppet-for-your-osint-investigation-95fdbb8b075a)
  - [Ultimate Guide to Sock Puppets](https://osintteam.blog/the-ultimate-guide-to-sockpuppets-in-osint-how-to-create-and-utilize-them-effectively-d088c2ed6e36)
  - [Fake Name Generator](https://www.fakenamegenerator.com/)
  - [This Person does not Exist](https://thispersondoesnotexist.com/)
  - Use separate browser profiles or isolation tools (e.g., **Firefox Multi‑Account Containers**) for any sock‑puppet activity.
  - Acquire disposable VoIP/SMS numbers (e.g., **Burner**, **Silent Link**) to satisfy platform verification without exposing real phone numbers.
  - Audit every browser extension before installation; supply‑chain attacks on popular add‑ons have targeted investigators since 2024.
  - Use dedicated browser profiles/containers per case and persona; avoid logging into personal accounts.
  - Prefer hardware‑backed passkeys for critical accounts; store recovery codes offline.
  - Maintain a minimal chain‑of‑custody: timestamp actions, hash key artifacts, and record tool versions per case.


## Decentralized Social Platforms

- **Bluesky AT Protocol**
  - Resolve handles via `https://bsky.social/xrpc/com.atproto.identity.resolveHandle?handle=<handle>` to get DID
  - For `did:plc` accounts, `https://plc.directory/<did>` returns the current DID document, including the PDS endpoint; it does not return the operation history. `did:web` accounts do not use the PLC directory.
  - Read alias history from `https://plc.directory/<did>/log` with `jq '.[].alsoKnownAs'`. The `/log/audit` endpoint wraps each operation in metadata, so its selector is `.[].operation.alsoKnownAs`.
  - Treat logged aliases as leads: the directory does not verify handle ownership. See the [PLC specification](https://web.plc.directory/spec/v0.1/did-plc) and [operation-log implementation](https://github.com/did-method-plc/did-method-plc/blob/main/packages/server/src/db/index.ts).
  - Real-time firehose: Use [Firesky](https://firesky.tv/) for live keyword/hashtag monitoring across entire network
  - Analytics: [SkyView](https://bsky.jazco.dev/) for follower graphs, post engagement, network analysis
  - Archive early: AT Protocol allows post deletion and handle migration; capture DIDs and post CIDs
  - Labelers and moderation: Check user's selected labelers (affects content visibility); different from centralized moderation
  - PDS (Personal Data Server): Users can self-host; identify via DID document to understand data custody
- **Mastodon / Fediverse**
  - Instance matters: `@user@mastodon.social` vs `@user@infosec.exchange` - different jurisdictions, moderation policies, logging practices
  - WebFinger for discovery: `https://<instance>/.well-known/webfinger?resource=acct:<user>@<instance>` returns ActivityPub actor URL
  - Cross-instance search: [FediSearch](https://fedisearch.skorpil.cz/) aggregates public posts; not all instances are indexed
  - Instance enumeration: [Fediverse Observer](https://fediverse.observer/), [Fediverse.party](https://fediverse.party/) for instance lists, stats, software versions
  - Graph analysis: Follower/following lists are public by default; export via API for network mapping
  - Privacy considerations: Some instances (e.g., Pixelfed, PeerTube) federate differently; check instance software type
  - Archive via API: ActivityPub objects are JSON-LD; capture `id`, `published`, `content`, `attributedTo` fields
  - Deleted content: Federation is asynchronous; deletions may not propagate immediately; check caches and relay instances

## Layer 2 / Rollup Analysis

- **zkSync Era / Polygon zkEVM**: Zero-knowledge proofs hide transaction details on L2; only deposit/withdrawal bridge events visible on L1. Use [zkSync Era Block Explorer](https://explorer.zksync.io/) and [PolygonScan zkEVM](https://zkevm.polygonscan.com/).
- **Arbitrum / Optimism**: Transactions batched and compressed; L2 state reconstructed from L1 calldata. Use [Arbiscan](https://arbiscan.io/) and [Optimistic Etherscan](https://optimistic.etherscan.io/). Check [L2Beat](https://l2beat.com/) for risk framework and technology stack.
- **StarkNet**: Cairo VM with STARK proofs; different address derivation. Use [Voyager](https://voyager.online/) or [StarkScan](https://starkscan.co/).
- **Base / Blast / Scroll**: OP Stack or ZK-rollups; similar challenges to above.
- **Privacy protocols on L2**:
  - Aztec Network: Programmable privacy with noir circuits; limited block explorer visibility.
  - Railgun: Privacy system for DeFi on Ethereum/Polygon/BSC; shielded pools obscure sender/receiver/amount.
  - Privacy Pools: Proposed Tornado Cash successor with association sets; not yet deployed at scale.
- **Challenges**:
  - Bridge mixers (Hop Protocol, Across, Stargate) create synthetic liquidity pools that break direct tracing; funds enter/exit via pool swaps.
  - Cross-rollup transfers further obfuscate trails; requires tracking via bridge contracts and relayer infrastructure.
  - Many L2s lack mature analytics tools; explorers show transactions but relationship graphs are sparse.
- **Methodology**:
  - Start with L1 bridge events (deposits/withdrawals); these anchor L2 activity to known addresses.
  - Use L2-specific explorers to trace activity within the rollup.
  - For privacy protocols, focus on timing analysis, deposit/withdrawal clustering, and off-chain metadata (transaction memos, Tornado Cash-style notes).

### Cautions (bridges and heuristics)

- Bridges/mixers/wrappers introduce mint/burn semantics; avoid assuming 1:1 flows without on‑chain proofs.
- MEV/sandwich and aggregator paths can create false "direct" trails; validate with multiple datasets.
- Cross‑label sanity: vendor labels can disagree; treat labels as hypotheses, not ground truth.
- **L2 finality**: Optimistic rollups have 7-day challenge periods; zkRollups finalize faster but proofs can be batched/delayed.


## Chronolocation and Time Analysis

### Shadow Analysis

- Use shadows to estimate the time of day and date when the image or video was captured.
- Methodology
  - Determine the length and direction of shadows in the image.
  - Identify objects casting the shadows (e.g., poles, buildings).
- Calculate Sun Position
  - Use the object's height and shadow length to calculate the solar elevation angle.
  - Determine the azimuth (sun's compass direction).
- Tools
  - [SunCalc](https://www.suncalc.org/)
  - [ShadeMap](https://shademap.app/) – interactive 3‑D shadow simulator
  - Bellingcat **Shadow‑Finder** micro‑tool
    - Input location coordinates.
    - Adjust dates and times to match shadow lengths and directions.
  - **SunCalc.net**: Similar tool with additional features.
  - NOAA Solar Calculator for precise solar angles by date/time.
  - Use UTC consistently across all notes and screenshots.
  - OSM map‑compare sites and EOX Cloudless layers to cross‑check base imagery.

### Astronomical Calculations

- For night images, use celestial bodies to determine time and location.
- Tools
  - [Stellarium](https://stellarium.org/): Planetarium software
  - SkyMap: Mobile app for stargazing.
  - [MoonCalc](https://www.mooncalc.org/)
- Methodology
  - Identify visible stars, constellations, or the moon phase.
  - Use software to simulate the sky at different times and locations.
  - Match the celestial arrangement in the image to a specific date and time.

### Satellite Imagery Time

- Use historical satellite imagery to determine changes over time.
- Tools
  - **Google Earth Pro**:
    - Use the historical imagery slider to view images from different dates.
  - [Sentinel Hub EO Browser](https://apps.sentinel-hub.com/eo-browser/)
    - Access Sentinel and Landsat data.
    - Create TimeLapse animations.
- Methodology
  - Enter the location coordinates.
  - Select appropriate satellite datasets (Sentinel-2, Landsat 8).
  - Analyze changes in the environment to narrow down dates.
  - Record coordinates in WKT and hash cached tilesets for reproducibility where feasible.


## Threat Actor Investigation

### Actor‑Centric Workflow

- Scoping
  - Define the actor hypothesis (e.g., APT28, APT29, Turla, Sandworm; APT10, APT41, Mustang Panda, Volt Typhoon).
  - Collect seed reports from CERTs and vendors; extract indicators and TTPs.
- Indicator harvesting
  - Parse IOCs (domains, IPs, hashes, JA3/JA4, user‑agents) from advisories and reports; normalize and de‑duplicate.
  - Validate IOCs with passive DNS, CT logs, sandbox submissions, and open telemetry where possible.
- Infrastructure mapping
  - Build pivots from CT logs (SANs, issuer, serials), shared hosting, name‑server reuse, registrar accounts, and HTML/page fingerprints.
  - Enrich with ASN/WHOIS history, RPKI/ROA status, geolocation, and hosting provider relationships.
- Artifact profiling
  - Extract PE/ELF metadata (PDB paths, compile timestamps, Rich headers, resources language, code‑signing certs).
  - Cluster with fuzzy hashes (SSDEEP/TLSH) and identify packers/loaders; search YARA and sandboxes for near‑matches.
- Social and procurement pivots
  - Pivot on developer handles, code snippets, academic theses, job posts, and procurement records that imply capability or mandate.
- Falsification and reporting
  - Weigh each linkage (weak/medium/strong); document alternatives; avoid single‑source attribution.
  - Map TTPs to MITRE ATT&CK and cite sources with exact sections/pages.

### Attribution Discipline

- Separate capability from intent and sponsorship; avoid mirror‑imaging.
- Use a rule‑of‑three: require at least three independent weak signals, or one strong + one weak, before asserting linkage.
- Prefer durable pivots (registrar accounts, code‑signing cert reuse, build path idioms) over ephemeral ones (resolving IPs).
- Clearly mark uncertainty levels and confidence (e.g., low/medium/high) and distinguish correlation from control.

