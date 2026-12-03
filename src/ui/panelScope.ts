import { XTS_FAILURE_CODES } from '../crypto/xts.js';
import { NEGATIVE_CLAIM, NEGATIVE_CLAIM_ID } from '../volume/negative-claim.js';
import { SECTOR_BYTES, SECTOR_COUNT } from '../volume/types.js';
import { h, replace } from './dom.js';
import type { LabContext } from './state.js';

/** What the adversary has done to this volume so far. */
export function mountLogPanel(ctx: LabContext): { root: HTMLElement; refresh: () => void } {
  const root = h('section', { class: 'card', id: 'session-log', 'aria-labelledby': 'log-title' }, [
    h('h2', { id: 'log-title', text: 'What has been done to this volume' }),
  ]);
  const resetButton = h('button', { type: 'button', id: 'reset-volume' }, [
    'Reformat with fresh keys',
  ]) as HTMLButtonElement;
  resetButton.addEventListener('click', () => {
    ctx.reset();
  });
  root.append(h('div', { class: 'controls' }, [resetButton]));
  const listHost = h('div', { role: 'status', 'aria-live': 'polite', id: 'log-host' });
  root.append(listHost);

  function refresh(): void {
    const entries = ctx.state.log;
    replace(listHost, [
      entries.length === 0
        ? h('p', {
            class: 'readout-note',
            text: 'Nothing yet. Every write, flip, copy, rollback and disk image will be listed here, newest first.',
          })
        : h(
            'ul',
            { class: 'log', role: 'list' },
            entries.slice(0, 20).map((entry) => h('li', { role: 'listitem', text: entry })),
          ),
    ]);
  }

  return { root, refresh };
}

/** Honest scoping, in-page. The same claims the README makes. */
export function scopeCard(): HTMLElement {
  return h('section', { class: 'card', id: 'scope', 'aria-labelledby': 'scope-title' }, [
    h('h2', { id: 'scope-title', text: 'Scope, and what this does not prove' }),

    h('h3', { text: `The negative claim this lab exists to demonstrate (${NEGATIVE_CLAIM_ID})` }),
    h('p', { 'data-negative-claim': NEGATIVE_CLAIM_ID, text: NEGATIVE_CLAIM }),
    h('p', {
      text: 'Acts 2 and 3 are the evidence fixture: drive the volume into a damaged or rolled-back state and every check XTS actually performs still reports success, with no failure code available to raise. The claim is printed inside that state rather than only here.',
    }),
    h('p', {
      class: 'readout-note',
      text: 'That claim is pinned to XTS, not to full-disk encryption in general. In Act 5 a verified tag detects edits, and a protected current version lets the reader reject an old, authentic record.',
    }),

    h('h3', { text: 'What is real' }),
    h('ul', { class: 'scope-list' }, [
      h('li', {
        text: 'The separate EME2 exhibit runs real historical EME* / EME2 encryption and decryption, including AD hashing, partial blocks and mask renewal. Independent OpenSSL/BigInt checks and published third-party regression vectors validate this research construction; they are not official IEEE 1619.2-2025 conformance tests. Its source links and limits are visible in the exhibit.',
      }),
      h('li', {
        text: 'XTS-AES-128 uses XEX tweaking, the GF(2^128) alpha ladder, and ciphertext stealing, checked against IEEE Std 1619-2007 vectors. The volume uses fixed 512-byte units. The reusable helper enforces SP 800-38E’s limit of 2^20 AES blocks per data unit.',
      }),
      h('li', {
        text: 'The AES block cipher itself comes from @noble/ciphers through its raw single-block API — a library whose latest audit is “at version 1.0.0, in Sep 2024, independently, by cure53”, while this lab pins ^2.4.0. The mode around it is this lab’s; the primitive inside it is not, deliberately.',
      }),
      h('li', {
        text: 'The AES-GCM in act 5 is the browser’s own WebCrypto implementation. Every BAD_TAG in that table is a tag your browser refused to verify.',
      }),
      h('li', {
        text: `The volume is ${SECTOR_COUNT} sectors of ${SECTOR_BYTES} bytes. Both keys are generated per session with crypto.getRandomValues, held in memory only, and never written to storage or sent anywhere.`,
      }),
    ]),

    h('h3', { text: 'What is a teaching device, not part of the cryptography' }),
    h('ul', { class: 'scope-list' }, [
      h('li', {
        text: 'The write log. This page remembers every plaintext ever written so it can print "what actually happened" beside "what XTS reported". A real disk driver has no such log — that is the entire point of the two-column read-out, and it is why the right-hand column is knowledge you would not have.',
      }),
      h('li', {
        text: 'The trusted version store in act 5 is a JavaScript number. In a real deployment it has to be a TPM, a secure element, or a Merkle root kept off the volume, and the checkbox in that act is there so the difference is not glossed over.',
      }),
      h('li', {
        text: 'Sector contents are short ASCII lines padded with spaces, so that damaged plaintext is legible as damage. Real disk sectors are not this compressible or this readable.',
      }),
    ]),

    h('h3', { text: 'What this does NOT prove' }),
    h('ul', { class: 'scope-list' }, [
      h('li', { text: 'It does not show a weakness in AES, or in XTS as a confidentiality mode. XTS does what it claims; the lab is about what it never claimed.' }),
      h('li', { text: 'It does not show that any particular product is vulnerable. BitLocker, FileVault and LUKS all layer other mechanisms around the mode, and what those buy is a question about each product, not about XTS.' }),
      h('li', { text: 'It does not measure how hard these attacks are to mount in practice. Every one of them assumes write access to the stored ciphertext, which is a real threat model for cloud volumes, backups and stolen hardware, and not a given everywhere else.' }),
      h('li', { text: 'It does not evaluate the narrowing attacks on XTS itself (the mode’s known malleability granularity and the plaintext-manipulation literature); the acts here are about the absence of authentication, not about distinguishing attacks.' }),
    ]),

    h('h3', { text: 'Not production cryptography' }),
    h('p', {
      text: `This is a teaching demo. It runs entirely in your browser with no backend, its keys live for as long as the tab does, and it exists to be broken. Do not use it to protect anything. The failure codes XTS itself can raise are ${XTS_FAILURE_CODES.join(', ')}, and all three are about invalid input, not tampering with stored ciphertext.`,
    }),

    h('details', { class: 'more' }, [
      h('summary', { text: 'Standards and prior art' }),
      h('ul', { class: 'scope-list' }, [
        h('li', { text: 'NIST SP 800-38E (2010) — Recommendation for Block Cipher Modes of Operation: the XTS-AES Mode for Confidentiality on Storage Devices. Cited here specifically for its storage-device scope and its statement that the mode does not authenticate the data or its source.' }),
        h('li', {}, [
          'NIST SP 800-38E Rev. 1 (initial public draft, September 2026) — clarifies that fixed-size XTS data units need not match device blocks exactly; this remains a draft, not the final recommendation. ',
          h('a', { href: 'https://csrc.nist.gov/pubs/sp/800/38/e/r1/ipd', target: '_blank', rel: 'noopener' }, ['NIST draft']),
          '.',
        ]),
        h('li', { text: 'IEEE Std 1619-2007 — Standard for Cryptographic Protection of Data on Block-Oriented Storage Devices, whose Annex B vectors this implementation is checked against.' }),
        h('li', { text: 'Rogaway (2004), "Efficient Instantiations of Tweakable Blockciphers and Refinements to Modes OCB and PMAC" — the XEX construction XTS is built on.' }),
        h('li', { text: 'NIST SP 800-38A, Appendix D "Error Properties" — cited by act 2 for what a flipped ciphertext bit does under CBC: the bit positions in error reappear in the decryption of the succeeding block, and no block after that.' }),
        h('li', { text: 'RFC 5116 section 1.2 — the AEAD interface, and its explicit statement that anti-replay is not addressed by it. That sentence is why act 5 has three stages.' }),
      ]),
    ]),
  ]);
}
