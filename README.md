# Sector Vault — XTS-AES, and the integrity check that isn't there

A browser demo of **XTS-AES** (NIST SP 800-38E / IEEE Std 1619-2007), the mode
almost all full-disk encryption uses. Write to a 16-sector volume, then edit the
encrypted bytes the way anyone holding the disk can: flip one bit, copy a block
somewhere else, put yesterday's sector back. Every one of those reads returns
plaintext and raises nothing, because the construction has nothing to raise it
with. Then add real AES-GCM and find out which of the three attacks that
actually stops.

**Live demo:** https://systemslibrarian.github.io/crypto-lab-sector-vault/

**New exhibit:** [EME2 wide-block comparison](https://systemslibrarian.github.io/crypto-lab-sector-vault/#wideblock-research).
Run real historical EME2 encryption/decryption beside XTS, including partial
blocks, ciphertext edits, associated-data changes and rollback. The exhibit
links its primary sources and explains its validation limits in the page.

---

## What It Is

**The primitives.** The lab implements the XTS-AES construction described in NIST SP 800-38E and IEEE Std 1619-2007: two independent keys, K1 for the data and K2 for the tweak;
`T_j = AES-K2(data unit sequence number) ⊗ α^j` in GF(2¹²⁸) modulo
`x¹²⁸ + x⁷ + x² + x + 1`; the XEX sandwich `C = AES-K1(P ⊕ T_j) ⊕ T_j`; and
ciphertext stealing for a data unit that is not a whole number of blocks. The
contrast in act 5 is AES-GCM (NIST SP 800-38D) through WebCrypto, with a fresh
96-bit nonce per write and the sector identity — and, at stage three, a
monotonic version — bound as associated data.

**What is hand-rolled and what is borrowed.** The tweak algebra, the XEX
tweaking and the ciphertext stealing are written out in `src/crypto/`, because
they are the thing this lab teaches and hiding them in a library would defeat
the point. The AES block cipher underneath is
[`@noble/ciphers`](https://github.com/paulmillr/noble-ciphers)' raw single-block
API (`expandKeyLE` + `encryptBlock`/`decryptBlock`); that library's latest audit
is "at version 1.0.0, in Sep 2024, independently, by [cure53]" and this lab pins
`^2.4.0`, which that audit does not cover. That library
exposes ECB but has no XTS, so building XEX over its vetted block primitive is
both the honest option and the only one. WebCrypto was not usable for the
primitive: it exposes no raw single-block AES, and the usual workaround (AES-CBC
under a zero IV over one block) coerces the very operation being taught into
something unreadable.

**The problem.** This lab encrypts a 512-byte sector in place, leaving no space
inside that sector for a nonce, tag, or version number. XTS expands data by zero
bytes and provides confidentiality only, not authentication of the data or its
source. NIST's [September 2026 initial draft of SP 800-38E Rev. 1](https://csrc.nist.gov/pubs/sp/800/38/e/r1/ipd)
clarifies that fixed-size XTS data units need not coincide exactly with physical
or logical blocks. This demo uses fixed 512-byte units. Its reusable helper
accepts units from 16 bytes up to the SP 800-38E limit of 2²⁰ AES blocks (16 MiB).

**The security model.** The adversary can read and write the stored ciphertext
and cannot read the keys. That is the model for a stolen laptop, a snapshotted
cloud volume, a backup server, or a malicious storage backend. Under it, XTS
keeps the plaintext secret and offers no opinion whatsoever about whether the
bytes it decrypts are the bytes anybody wrote.

**The negative claim.** *XTS-based, confidentiality-only full-disk encryption
does not detect adversarial modification or rollback.* It is pinned to XTS, not
to full-disk encryption in general: act 5 demonstrates authenticated sector contents and a separate, protected
version check for freshness. It is asserted as a test, not as prose — see
`e2e/claims.spec.ts` and the `NEG-1` case in `src/crypto/xts.test.ts`.

**Not production cryptography.** A teaching demo, running entirely in the
browser with no backend, whose session keys live as long as the tab does. It
exists to be broken. Do not use it to protect anything.

## Exhibits

1. **The disk.** Sixteen 512-byte sectors under XTS-AES-128. Write text into a
   sector, read it back, and inspect the ciphertext block by block. Every read
   prints two columns: *what XTS reported* — bytes returned, failure code none,
   errors raised zero, always — beside *what actually happened*, which the page
   knows only because it keeps a write log no disk driver has.
2. **The tweak, one multiplication at a time.** The headline mechanism, stepped
   rather than described. `T₀ = AES-K2(sector)`, then one multiply by α per
   block: a single left shift of all 128 bits and one conditional XOR of `0x87`,
   with the carry bit that decides it called out on the real bytes. Beside it,
   the XEX sandwich for the selected block — P, T, P⊕T, the AES output, and the
   ciphertext — compared byte-for-byte against what is actually on the platter.
3. **Flip one bit.** Choose a sector, a byte offset and a bit. Its own 16-byte
   block decrypts to noise; the other thirty-one are perfect; nothing is raised.
   The panel measures how much of the damaged block still reads as text, so
   "decrypts to garbage" is a number rather than an adjective.
4. **Move it, or put it back.** Copy a ciphertext block to another offset, or a
   whole sector to another sector number, and the page prints the tweak that
   made those bytes beside the tweak they are now being read under. That is
   **CORRUPTED (UNDETECTED)** — corrupted is what happened, undetected is what
   the construction did about it. Then restore an earlier image of a sector:
   that one decrypts perfectly and correctly, because nothing binds a version.
   Wrong data, no corruption, no signal at all.
5. **Watermarking.** XTS is deterministic per (sector, block index), so two disk
   images can be diffed directly. Take snapshots and read off, with no key,
   exactly which 16-byte blocks changed and which returned to a value they held
   before. Restoring an image and writing the original contents again look alike.
6. **What integrity would actually buy you.** Three attacks against three
   constructions, all nine cells run live when the panel renders:

   | | Bit modification | Relocation | Rollback |
   |---|---|---|---|
   | **XTS-AES** | CORRUPTED (UNDETECTED) | CORRUPTED (UNDETECTED) — tweak is position-bound | succeeds cleanly |
   | **AES-GCM, sector identity as AAD** | BAD_TAG | BAD_TAG | still authenticates |
   | **AES-GCM + protected monotonic version** | BAD_TAG | BAD_TAG | STALE_VERSION |

   The interesting cell is the middle row's last one. An AEAD authenticates a
   ciphertext; it does not provide freshness, and RFC 5116 §1.2 says so in as
   many words. A whole old record replayed at its own sector number
   authenticates perfectly. A checkbox on that panel hands the version store to
   the attacker as well, and stage three falls straight back to stage two —
   because "protected" is load-bearing, and a panel that ended on a clean win
   would be lying.

## Challenge: What Does the Read Return?

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-sector-vault/#challenge) lets students write and run Python in the page. It has one exercise, at advanced level.

| The program receives | It must return |
| --- | --- |
| eight edits of stored sectors, each with its mode, all versions that were written, what the attacker changed, and who owns the version store | a list of eight outcomes in the words of act 5: `"NO_EFFECT"`, `"SUCCEEDS_CLEANLY"`, `"CORRUPTED_UNDETECTED"`, `"BAD_TAG"` or `"STALE_VERSION"` |

A game is won only when all answers agree with the lab. The lab computes no outcome before it has the answers. It then writes every version with this page's own ciphers under fresh keys, makes the edit on the stored bytes and reads the sector again.

| Program | Predicted wins | Why |
| --- | --- | --- |
| The worked solution | every game | It asks what the edited bytes decrypt to, whether a tag covers them, and whether a store remembers the version. |
| The starter, which answers `"BAD_TAG"` for everything | none | In every game all five outcomes appear. |
| A program that lets the tag stop an old sector | none | In every game an old sector with a genuine tag is read without an error. |
| The best guess without the facts | 1 in 21,840 | The answers are drawn first, and the 21,840 possible lists are equally likely. |

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. An exception, a wrong return type or a timeout stops the run as an error and is never counted as a win. `BAD_TAG` and `STALE_VERSION` mean that somebody notices. The other three mean that nobody does.

The rules of the game are in `src/challenge/who-notices.ts`. Python runs in the browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `sector-vault-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else. Its source is in [`python/`](python/), with its own [README](python/README.md).

## When to Use It

- **Use XTS** when you are encrypting a block device in place, the data unit is
  a fixed-size sector, and there is genuinely nowhere to store per-sector
  metadata. It is the right answer to that constraint and it is a good one:
  position-bound, zero-expansion, parallel, seekable.
- **Use it alongside something else** when the threat model includes an attacker
  who can *write* to the storage. Use authenticated data and sector identity.
  Detecting replay also requires a trusted freshness reference. Ordinary unkeyed
  checksums help detect accidental damage and can be recomputed by a malicious writer.
- **Do NOT use XTS** as if it were authenticated encryption. It carries no tag,
  and there is no configuration, key size or library that adds one. If you need
  to know that stored data is unmodified and current, you need a tag, a nonce
  and a freshness anchor, and you need somewhere to put them.
- **Do NOT use this repository's code** for anything but learning.

## Live Demo

https://systemslibrarian.github.io/crypto-lab-sector-vault/

Write to a sector and watch its ciphertext change. Select a block and step the
tweak ladder through the GF(2¹²⁸) shift-and-reduce. Flip a bit and watch exactly
one block die while the failure-code list stays empty. Copy a block somewhere it
does not belong. Roll a sector back and get a clean read of stale data. Take two
disk images and read the diff with no key. Then open act 5 and hand the attacker
the version store.

## What Can Go Wrong

The attacks the page lets you run, and what each one costs in the real world:

- **Silent single-block modification.** One flipped ciphertext bit replaces
  sixteen plaintext bytes with unpredictable noise, and the read succeeds. On a
  filesystem that is a corrupted inode, a mangled config line, or — if the
  attacker knows the layout — sixteen bytes of a security decision replaced with
  bytes nobody chose. The attacker does not get to choose the result, but they
  do get to choose *where* it lands, and nothing reports it.
- **Relocation.** Ciphertext is bound to its position by the tweak, so moving it
  does not hand the attacker a chosen plaintext — it hands the reader different,
  wrong plaintext. That is a weaker attack than a chosen-plaintext swap and a
  much worse outcome than an error: the data is wrong and the system is content.
- **Rollback.** The one that survives an AEAD. Restoring an earlier ciphertext
  for a sector returns data that is authentic, correctly placed, internally
  consistent and out of date. Revoked credentials come back. A patched
  configuration un-patches itself. A balance returns to what it was.
- **Watermarking and change tracking.** Determinism per (sector, block index)
  means two images reveal which blocks differ at the two observation times,
  without a key. How much that costs depends entirely on what the plaintext is:
  a database index changing on a schedule leaks a great deal, a compressed
  archive almost nothing.
- **The nonce trap in the fix.** The obvious way to add GCM to a disk — use the
  sector number as the nonce — reuses one nonce under one key on every rewrite,
  which exposes the XOR of the overlapping plaintext bytes and can compromise
  authentication. That is a worse failure than the one being fixed.
  See [Nonce Collision](https://systemslibrarian.github.io/crypto-lab-nonce-collision/)
  and [Nonce Guard](https://systemslibrarian.github.io/crypto-lab-nonce-guard/).
- **The trusted store in the fix.** A version counter only defeats rollback if
  the attacker cannot roll the counter back too. On a volume they fully control,
  it has to live in a TPM, a secure element, or a Merkle structure whose root is
  kept off the disk. Otherwise stage three has moved the rollback target, not
  removed it.
- **What this demo does NOT prove.** It shows no weakness in AES, and none in
  XTS as a confidentiality mode — XTS does what it claims. It does not show that
  any particular product is vulnerable; BitLocker, FileVault and LUKS all layer
  other mechanisms around the mode. It does not measure how hard these attacks
  are to mount. And it does not touch the distinguishing and
  plaintext-manipulation literature on XTS itself; the subject here is the
  absence of authentication, not the mode's malleability granularity.

## Real-World Usage

XTS-AES is what BitLocker (XTS-AES-128/256 since Windows 10), FileVault 2,
LUKS/dm-crypt (`aes-xts-plain64`, the default in cryptsetup), VeraCrypt, and
most cloud block-storage encryption use. NIST approved it in SP 800-38E in 2010,
scoped explicitly to storage devices, and the standard is unusually direct that
the mode "does not provide authentication of the data or its source".

That is a design choice with a cost, not an oversight — and it is not true that
nobody pays the cost. `dm-integrity` carries a per-sector tag underneath
dm-crypt; ZFS and Btrfs checksum at the block level; and T10 Protection
Information adds eight bytes of metadata per sector on enterprise SAS drives
precisely so that there is room. Each of those buys the metadata space
that this lab's in-place sector example lacks.

## How to Run Locally

```bash
npm install
npm run dev          # http://localhost:5173/crypto-lab-sector-vault/
npm test             # unit + KAT suite (Vitest)
npm run build        # typecheck, then production build
npm run test:a11y    # WCAG 2.1 AA gate against the production build
npm run test:claims  # the claims suite: does the page tell the truth?
```

The a11y and claims suites need a browser once:
`npx playwright install chromium`.

## Build & Verify

`npm test` runs the Python kit's tests and **173 unit tests** across 17 files. **24 original tests are
known-answer tests against published vectors**, covering 16 vectors in total:

| Source | File | What is pinned |
|---|---|---|
| IEEE Std 1619-2007 Annex B / NIST SP 800-38E | `src/crypto/xts.test.ts` | Vectors 2, 3 and 15–18 in full — including all four ciphertext-stealing lengths — plus vectors 4 (XTS-AES-128, 512 bytes) and 10 (XTS-AES-256, 512 bytes) by their published 32-byte prefix. Legacy vector 1 has identical zero-key halves and is now a rejection test for the public constructor. |
| FIPS-197 (2001) Appendix C | `src/crypto/aes-block.test.ts` | AES-128, AES-192 and AES-256 single-block encryption and decryption, so the borrowed primitive is checked before any mode vector is trusted |
| [McGrew and Viega GCM submission, Appendix B](https://csrc.nist.rip/groups/ST/toolkit/BCM/documents/proposedmodes/gcm/gcm-spec.pdf) | `src/crypto/gcm.test.ts` | Cases 2, 3 (64-byte plaintext), 4 and 14 check the browser's AES-GCM. NIST SP 800-38D specifies the mode. |

**Standards reviewed 15 November 2026:** the AES block vectors are those of
[FIPS 197 (2001) Appendix C](https://csrc.nist.gov/pubs/fips/197/final), C.1–C.3;
the 2023 update's Appendix C prints no vectors and points to NIST's online
examples instead. The RFC 5116 sentence act 5 relies on — the AEAD interface
"does not address security protocol issues such as anti-replay services" — is
in [§1.2 "Scope"](https://www.rfc-editor.org/rfc/rfc5116.html#section-1.2), not
§1.1 as previously cited. Act 2's contrast with CBC said a flipped ciphertext bit
would "carry the damage forward into every following block"; per
[SP 800-38A](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf)
Appendix D the bit positions in error reappear in the decryption of the
*succeeding* block and in no block after that, which is what the panel now says.
Two SP 800-38E locators in `src/crypto/xts.ts` were also wrong: "does not provide
authentication of the data or its source" is in the Abstract, restated in §3
"Introduction" (§4 is "Conformance"), and SP 800-38E has no §5.3.2 — its §5 is the
ordering convention for the ciphertext-stealing case, while the stealing procedure
itself is specified in IEEE Std 1619-2007.

The EME2 additions use separate evidence: six third-party self-generated
regression vectors and an independent OpenSSL/BigInt transcription, across
both AES key sizes and message/AD boundaries. They are **not official IEEE
vectors**. The 39 new tests also check diffusion measurements, replay,
input isolation and the exhibit's resource limits.

Beyond the stored vectors, `src/crypto/xts.cross.test.ts` runs an **independent
cross-implementation oracle**: OpenSSL's own `aes-128-xts` and `aes-256-xts`
through `node:crypto`, over thirteen data-unit lengths and random keys and
sequence numbers, both directions. That is what covers the 480 bytes of vectors
4 and 10 that this repository transcribes only a prefix of, and it is the check
that a from-scratch implementation agreeing with itself cannot give you.

`npm run test:a11y` runs the **WCAG 2.1 AA gate**: `@axe-core/playwright` over
the *production build*, driven through every state the lab paints — the arrival
state, the tweak ladder in both branches of the GF(2¹²⁸) reduction, a damaged
block cell, a corrupted sector tile, an `aria-invalid` refusal, a relocated
block, a stale read, the 512-cell watermark grid, act 5 with and without a
protected version store, all EME2 controls, all six disclosures open, four hover
states and three focus rings — at 1280px, 380px and 280px. It asserts axe's `incomplete` bucket as well
as `violations`, computes contrast arithmetically over composited backdrops,
measures non-text contrast per border side, and checks reflow, which axe has no
rule for. `e2e/nontext-baseline.ts` is **empty**, and that is the terminal state
of its ratchet rather than an unrun check.

`npm run test:claims` runs the browser tests of the Challenge and **25 tests that check the page tells the truth**,
built on independent re-derivation rather than internal agreement: the tweak
ladder is re-checked with BigInt shifts instead of the source's byte-at-a-time
carry chain, the damaged-block counter against an independent count of the cells
the page painted, the storage overhead against the byte counts printed beside
it, and the failure-code inventory against a read-out that names the same codes
in entirely different markup.

**The negative claim is a fixture, not a disclaimer.** Five of those claims
tests drive the page into a state where every check XTS actually performs — key
length and data-unit length, both really executed against the real key and the
real stored bytes — reports success, and the data is wrong anyway. They assert
that the fixture is reachable through the UI, that every rendered check verdict
in it is green (enumerated from what the page painted, not from a flag the test
sets), that the two checks the mode does NOT have are rendered as absences
rather than quietly omitted, and that the claim itself is on screen in that
state: visible, inside the panel that demonstrates it, not behind a disclosure
and not only in this README. It retires with its fixture — repair the sector and
the claim is gone.

The original XTS/GCM suites were **mutation-tested**: seven separate inversions in
the source — the reduction condition, the α ladder, the rollback classification,
the stage-two rollback outcome, the block-cell fill rule, the negative claim's
own rendering, and a check inside its fixture — each with the build succeeding
and the bundle hash changing, and each confirmed to make the owning test fail by
name. Three of those runs exposed real gaps, which were fixed rather than
explained: a page-level check that only ever inspected block 0 (where α⁰ is the
identity, so a broken ladder was invisible), an O(n²) test that timed out under
load, and two unreachable failure branches in the check inventory, which were
made reachable and tested rather than deleted or left dead.

The Challenge adds:

- 11 unit tests: scenarios worked out by hand and run with the lab's own code, the win and lose check, fresh scenarios, and every refused answer.
- 16 tests of the Python kit, which run with `npm test` and need only Python 3.10 or newer.
- 13 browser tests that run real Python in the page, with an axe check of the finished panel at three widths.
- `npm run test:challenge-mutations`, which makes 5 deliberate mistakes in the rules, one at a time, and requires a named test to fail for each. The record is `mutation-evidence-challenge.json`.

## Performance

Everything runs in the browser on 8 KB of data, so there is nothing to tune. The
whole volume is 16 × 512 bytes = 512 AES blocks; encrypting or decrypting a
sector is 32 block operations plus 32 GF(2¹²⁸) doublings, and the page
re-decrypts every sector on every render without a measurable pause. Act 5 is
the slowest thing here, and it is slow only in the sense that it runs nine
real experiments, six of them through WebCrypto, before painting — which is why
the gate waits on its table rather than on a timer.

## Wide-block comparison

The separate [runnable EME2 exhibit](https://systemslibrarian.github.io/crypto-lab-sector-vault/#wideblock-research)
compares actual XTS and EME2 outputs for 512-, 513- and 2064-byte data units.
Change one plaintext bit, flip a ciphertext bit, splice a block, change the
address/AD or restore an old version. Each map counts changed blocks and bits
from the computed bytes. Diffusion does not authenticate ciphertext or prevent
rollback. XTS, AES-GCM and trusted-version lessons remain available above.

`src/crypto/eme2.ts` implements Halevi's [EME* construction](https://eprint.iacr.org/2004/125)
(27 May 2004) with byte encoding from the archived IEEE P1619.2/D9 draft
(December 2008). It supports AES-128/256, independent masks, AD hashing,
partial blocks and mask renewal. Bounds of 16–8192 data bytes and 0–4096 AD
bytes are this exhibit's limits, not IEEE limits. The UI uses AES-128 with
fresh in-memory keys; it is a separate synthetic data unit, not a disk mode
selector or a replacement for the main volume.

The public [IEEE 1619.2-2025 record](https://standards.ieee.org/ieee/1619.2/11949/)
(published 20 November 2025; active) establishes current status and EAD scope.
**This research implementation does not claim conformance to that edition.**
Validation uses an independent OpenSSL/BigInt transcription and six published
third-party self-generated regression vectors, not official IEEE vectors.
See [construction, source fingerprints, key ordering and test evidence](docs/eme2-validation.md).

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **XTS-AES storage mode.** Morris Dworkin. Recommendation for Block Cipher Modes of Operation: The XTS-AES Mode for Confidentiality on Storage Devices. NIST SP 800-38E, 2010. [doi:10.6028/NIST.SP.800-38E](https://doi.org/10.6028/NIST.SP.800-38E). The original final NIST profile for the XTS-AES storage mode shown in the lab.
- **Original XEX tweakable-block construction.** Phillip Rogaway. Efficient Instantiations of Tweakable Blockciphers and Refinements to Modes OCB and PMAC. Advances in Cryptology — ASIACRYPT 2004, LNCS 3329, pp. 16–31, 2004. [doi:10.1007/978-3-540-30539-2_2](https://doi.org/10.1007/978-3-540-30539-2_2). Rogaway’s original XE/XEX constructions explain the tweakable-block foundation behind XTS. Read this for the XEX layer and SP 800-38E for the separate storage-mode profile; the paper does not specify the lab’s EME2 comparison.
- **Plaintext-recovery attacks on XTS.** Takanori Isobe and Kazuhiko Minematsu. Plaintext Recovery Attacks Against XTS Beyond Collisions. Selected Areas in Cryptography — SAC 2019, Springer LNCS, pp. 103–123, 2020. [doi:10.1007/978-3-030-38471-5_5](https://doi.org/10.1007/978-3-030-38471-5_5). Attacks on the XTS mode itself that recover plaintext, going beyond collision-based attacks: the literature on XTS itself that the lab’s scope section says it does not evaluate, a separate subject from the missing integrity check shown here.
- **Rollback and state continuity.** Bryan Parno, Jacob R. Lorch, John R. Douceur, James Mickens and Jonathan M. McCune. Memoir: Practical State Continuity for Protected Modules. IEEE Symposium on Security and Privacy, pp. 379–394, 2011. [doi:10.1109/SP.2011.38](https://doi.org/10.1109/SP.2011.38). Explains why confidentiality and integrity are not enough when stored state can be rolled back to a correct but stale version, and resists rollback by keeping a summary of the request history in protected NVRAM: the rollback of act 3 and the trusted version store that act 5 says the fix depends on.
- **Per-sector integrity under full-disk encryption.** Milan Brož, Mikuláš Patočka and Vashek Matyáš. Practical Cryptographic Data Integrity Protection with Full Disk Encryption. IFIP SEC 2018, IFIP AICT 529, pp. 79–93, Springer, 2018. [doi:10.1007/978-3-319-99828-2_6](https://doi.org/10.1007/978-3-319-99828-2_6). Starts from this lab’s point, that full-disk encryption gives confidentiality but generally no cryptographic integrity, and adds per-sector metadata fields in software to provide both, the per-sector metadata space that act 5 says this lab’s in-place sectors lack; the implementation has been in the Linux kernel since version 4.12.
- **GCM authenticated encryption.** Morris J. Dworkin. Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC. NIST SP 800-38D, 2007. [doi:10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D). The GCM specification for the encrypted record layer.
- **Original EME* wide-block construction.** Shai Halevi. EME*: Extending EME to Handle Arbitrary-Length Messages with Associated Data. Progress in Cryptology — INDOCRYPT 2004, Springer LNCS, pp. 315–327, 2004. [doi:10.1007/978-3-540-30556-9_25](https://doi.org/10.1007/978-3-540-30556-9_25). The construction the lab’s EME2 exhibit runs beside XTS: EME extended to messages of arbitrary length with associated data. The exhibit shows that its wider spread of a ciphertext change still raises no error.
- **AES primitive.** National Institute of Standards and Technology (US). Advanced Encryption Standard (AES). FIPS 197, updated edition, NIST, 2023. [doi:10.6028/NIST.FIPS.197-upd1](https://doi.org/10.6028/NIST.FIPS.197-upd1). The updated AES standard defining the underlying block cipher.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Stream Ward](https://systemslibrarian.github.io/crypto-lab-stream-ward/)
- [AES Modes](https://systemslibrarian.github.io/crypto-lab-aes-modes/)
- [Nonce Collision](https://systemslibrarian.github.io/crypto-lab-nonce-collision/)
- [Nonce Guard](https://systemslibrarian.github.io/crypto-lab-nonce-guard/)
- [Padding Oracle](https://systemslibrarian.github.io/crypto-lab-padding-oracle/)

<!-- END GENERATED RELATED DEMOS -->

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
