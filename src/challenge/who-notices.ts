/**
 * Challenge game: say what a read returns after somebody edited the stored bytes.
 *
 * Every game has eight edits. In each one an attacker without a key changes one stored sector: a
 * flipped bit, a sector from another place, one old block or a whole old sector. The sector is
 * encrypted with XTS-AES, EME2, AES-GCM, or AES-GCM with a version number. The student names the
 * outcome in the words of act 5. Then the lab writes every version with its own ciphers, makes the
 * edit on the stored bytes and reads the sector again.
 */
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';

import { equalBytes, sequenceNumberToBlock } from '../crypto/bytes.js';
import { createEme2Cipher } from '../crypto/eme2.js';
import { importGcmKey, openSector, sealSector, type SectorRecord } from '../crypto/gcm.js';
import { flipCiphertextBit, relocateSector, rollbackSector } from '../volume/attacks.js';
import type { OutcomeCode } from '../volume/comparison.js';
import { textToSector } from '../volume/text.js';
import { BLOCK_BYTES, BLOCKS_PER_SECTOR, SECTOR_COUNT, type ReadStatus } from '../volume/types.js';
import { SectorVolume } from '../volume/volume.js';
import { createScenarioGame, pick, randomBelow, type Outcome, type ScenarioRules } from './scenario-game';

export const MODES = ['XTS-AES', 'EME2', 'AES-GCM', 'AES-GCM + version'] as const;
export type Mode = (typeof MODES)[number];
/** The five outcomes of the comparison table in act 5. */
export const ANSWERS: readonly OutcomeCode[] = ['NO_EFFECT', 'SUCCEEDS_CLEANLY', 'CORRUPTED_UNDETECTED', 'BAD_TAG', 'STALE_VERSION'];
export const CASES = 8;

export interface Edit {
  readonly kind: 'flip_bit' | 'move_sector' | 'copy_block' | 'restore_sector';
  /** For flip_bit and copy_block: which block of 16 bytes, 0 to 3. */
  readonly block?: number;
  /** For copy_block and restore_sector: which old version, counted from 1. */
  readonly version?: number;
  /** For move_sector: where the other sector was stored. */
  readonly from_sector?: number;
}

/** The four fields of a text. Each fills one block of 16 bytes. */
type Fields = readonly string[];

export interface Case {
  readonly mode: Mode;
  readonly sector: number;
  /** All texts written to this sector, the oldest first. */
  readonly versions: readonly Fields[];
  readonly edit: Edit;
  readonly version_store: 'protected' | 'attacker' | null;
}

const SHAPE = '"NO_EFFECT", "SUCCEEDS_CLEANLY", "CORRUPTED_UNDETECTED", "BAD_TAG" or "STALE_VERSION".';

export const rules: ScenarioRules<OutcomeCode> = {
  exercise: 'who-notices',
  noun: 'edit',
  shape: SHAPE,
  read(item, place) {
    const found = ANSWERS.find((answer) => answer === item);
    if (!found) throw new Error(`Item ${place} of your list is not one of the five outcomes: ${SHAPE}`);
    return found;
  },
  agrees: (prediction, answer) => prediction === answer,
  say: (prediction) => prediction,
  toWire: (value) => value,
};

/* ---------- On paper ---------- */

export interface Reading {
  readonly right: OutcomeCode;
  readonly careless: {
    readonly tagStopsOldSectors: OutcomeCode;
    readonly versionAlwaysStopsOldSectors: OutcomeCode;
    readonly eme2Notices: OutcomeCode;
    readonly eme2IsLikeXts: OutcomeCode;
    readonly copiedBlockIsDamage: OutcomeCode;
    readonly copiedBlockNeverMatters: OutcomeCode;
    readonly oldMeansDifferent: OutcomeCode;
  };
}

const sameFields = (a: Fields, b: Fields): boolean => a.every((field, place) => field === b[place]);

/** Think a case through on paper: the right answer, and seven careless ones. */
export function readCase({ mode, versions, edit, version_store }: Case): Reading {
  const latest = versions[versions.length - 1]!;
  const tagged = mode === 'AES-GCM' || mode === 'AES-GCM + version';
  /** What the owner of the key sees when these fields come back without an error. */
  const name = (fields: Fields): OutcomeCode =>
    sameFields(fields, latest) ? 'NO_EFFECT' : versions.some((one) => sameFields(one, fields)) ? 'SUCCEEDS_CLEANLY' : 'CORRUPTED_UNDETECTED';
  const all = (right: OutcomeCode, other: Partial<Reading['careless']> = {}): Reading => ({
    right,
    careless: {
      tagStopsOldSectors: right, versionAlwaysStopsOldSectors: right, eme2Notices: right, eme2IsLikeXts: right,
      copiedBlockIsDamage: right, copiedBlockNeverMatters: right, oldMeansDifferent: right, ...other,
    },
  });

  if (edit.kind === 'restore_sector') {
    // The old bytes are genuine for this place. Only a store that the attacker cannot change knows better.
    const right = version_store === 'protected' ? 'STALE_VERSION' : name(versions[edit.version! - 1]!);
    return all(right, {
      ...(tagged ? { tagStopsOldSectors: 'STALE_VERSION' } : {}),
      ...(version_store ? { versionAlwaysStopsOldSectors: 'STALE_VERSION' } : {}),
      ...(right === 'NO_EFFECT' ? { oldMeansDifferent: 'SUCCEEDS_CLEANLY' } : {}),
    });
  }
  if (tagged) return all('BAD_TAG');
  if (edit.kind !== 'copy_block') return all('CORRUPTED_UNDETECTED', mode === 'EME2' ? { eme2Notices: 'BAD_TAG' } : {});

  const old = versions[edit.version! - 1]!;
  const mixed = name(latest.map((field, block) => (block === edit.block ? old[block]! : field)));
  if (mode === 'XTS-AES') return all(mixed, { copiedBlockIsDamage: 'CORRUPTED_UNDETECTED', copiedBlockNeverMatters: 'NO_EFFECT' });
  // EME2 mixes the whole sector: the block fits only if both texts are the same.
  return sameFields(old, latest) ? all('NO_EFFECT', { eme2IsLikeXts: mixed }) : all('CORRUPTED_UNDETECTED', { eme2Notices: 'BAD_TAG', eme2IsLikeXts: mixed });
}

/* ---------- Drawing ---------- */

const VALUES: readonly Fields[] = [
  ['ACCT 4417', 'ACCT 9002', 'ACCT 1385'],
  ['BALANCE 100', 'BALANCE 250', 'BALANCE 900'],
  ['HOLD NONE', 'HOLD PART', 'HOLD FULL'],
  ['LIMIT 50', 'LIMIT 500', 'LIMIT 5000'],
];
const randomFields = (): string[] => VALUES.map(pick);

/** Two to four writes. A new write changes some fields, or it writes an earlier text again. */
function randomVersions(): Fields[] {
  const versions: Fields[] = [randomFields()];
  for (let more = 1 + randomBelow(3); more > 0; more -= 1) {
    if (randomBelow(3) === 0) {
      versions.push([...pick(versions)]);
      continue;
    }
    const fields = [...versions[versions.length - 1]!];
    for (let changes = 1 + randomBelow(4); changes > 0; changes -= 1) {
      const place = randomBelow(fields.length);
      fields[place] = pick(VALUES[place]!);
    }
    versions.push(fields);
  }
  return versions;
}

const KINDS: readonly Edit['kind'][] = [
  'restore_sector', 'restore_sector', 'copy_block', 'copy_block', 'copy_block', 'copy_block', 'flip_bit', 'move_sector',
];

function randomCase(): Case {
  const mode = pick(MODES);
  const versions = randomVersions();
  const sector = randomBelow(SECTOR_COUNT);
  const kind = pick(KINDS);
  return {
    mode,
    sector,
    versions,
    edit: {
      kind,
      ...(kind === 'restore_sector' || kind === 'copy_block' ? { version: 1 + randomBelow(versions.length - 1) } : {}),
      ...(kind === 'flip_bit' || kind === 'copy_block' ? { block: randomBelow(VALUES.length) } : {}),
      ...(kind === 'move_sector' ? { from_sector: (sector + 1 + randomBelow(SECTOR_COUNT - 1)) % SECTOR_COUNT } : {}),
    },
    version_store: mode === 'AES-GCM + version' ? pick(['protected', 'attacker'] as const) : null,
  };
}

function caseWith(answer: OutcomeCode): Case {
  let one = randomCase();
  while (readCase(one).right !== answer) one = randomCase();
  return one;
}

/** Every outcome appears, and the two that need no tag appear at least twice: 21,840 lists. */
export function allowed(answers: readonly OutcomeCode[]): boolean {
  const count = (wanted: OutcomeCode) => answers.filter((answer) => answer === wanted).length;
  return ANSWERS.every((answer) => count(answer) >= (answer === 'NO_EFFECT' || answer === 'CORRUPTED_UNDETECTED' ? 2 : 1));
}

/** Draw the answers first, then edits that have them and in which every careless rule is wrong. */
export function drawCases(): Case[] {
  let answers = Array.from({ length: CASES }, () => pick(ANSWERS));
  while (!allowed(answers)) answers = Array.from({ length: CASES }, () => pick(ANSWERS));
  const cases = answers.map(caseWith);
  for (;;) {
    const reading = cases.map(readCase);
    const names = Object.keys(reading[0]!.careless) as (keyof Reading['careless'])[];
    if (names.every((name) => reading.some((one) => one.careless[name] !== one.right))) return cases;
    const place = randomBelow(CASES); // change one edit and look again
    cases[place] = caseWith(answers[place]!);
  }
}

/* ---------- Running it ---------- */

const randomBytes = (size: number): Uint8Array => crypto.getRandomValues(new Uint8Array(size));

/** Each field fills one block of 16 bytes. The rest of the sector is blank. */
const toSector = (fields: Fields): Uint8Array => textToSector(fields.map((field) => field.padEnd(BLOCK_BYTES)).join(''));

const blockOf = (bytes: Uint8Array, block: number): Uint8Array => bytes.subarray(block * BLOCK_BYTES, (block + 1) * BLOCK_BYTES);

const STATUS: Record<ReadStatus, OutcomeCode> = {
  INTACT: 'NO_EFFECT',
  SUCCEEDS_CLEANLY_STALE: 'SUCCEEDS_CLEANLY',
  CORRUPTED_UNDETECTED: 'CORRUPTED_UNDETECTED',
};

const WHY = {
  NO_EFFECT: 'The read returned exactly the latest text, and no error.',
  SUCCEEDS_CLEANLY: 'The read returned the complete text of an older version, and no error.',
  BAD_TAG: 'The tag did not verify, so the read stopped with an error and returned nothing.',
} as const;

function report(answer: 'NO_EFFECT' | 'SUCCEEDS_CLEANLY' | 'CORRUPTED_UNDETECTED', changedBlocks: number): Outcome<OutcomeCode> {
  return {
    answer,
    why: answer === 'CORRUPTED_UNDETECTED'
      ? `The read returned a text that was never written to this sector (${changedBlocks} of ${BLOCKS_PER_SECTOR} blocks differ from the latest text), and no error.`
      : WHY[answer],
    evidence: { changed_blocks: changedBlocks },
  };
}

/** Compare what a read returned with everything that was written to the sector. */
function compare(read: Uint8Array, texts: readonly Uint8Array[]): Outcome<OutcomeCode> {
  const latest = texts[texts.length - 1]!;
  const changed = Array.from({ length: BLOCKS_PER_SECTOR }, (_, block) => !equalBytes(blockOf(read, block), blockOf(latest, block))).filter(Boolean).length;
  if (changed === 0) return report('NO_EFFECT', 0);
  return report(texts.some((text) => equalBytes(text, read)) ? 'SUCCEEDS_CLEANLY' : 'CORRUPTED_UNDETECTED', changed);
}

export async function runCase(one: Case): Promise<Outcome<OutcomeCode>> {
  if (one.mode === 'XTS-AES') return runXts(one);
  if (one.mode === 'EME2') return runEme2(one);
  return runGcm(one);
}

/** The volume of acts 1 to 3, with its own attacks and its own judgement of the read. */
function runXts({ sector, versions, edit }: Case): Outcome<OutcomeCode> {
  const volume = new SectorVolume({ k1: randomBytes(16), k2: randomBytes(16) });
  for (const fields of versions) volume.write(sector, toSector(fields), fields.join(' '));
  if (edit.kind === 'flip_bit') {
    flipCiphertextBit(volume, sector, edit.block! * BLOCK_BYTES + randomBelow(BLOCK_BYTES), randomBelow(8));
  } else if (edit.kind === 'move_sector') {
    volume.write(edit.from_sector!, toSector(randomFields()), 'another record');
    relocateSector(volume, edit.from_sector!, sector);
  } else if (edit.kind === 'restore_sector') {
    rollbackSector(volume, sector, edit.version!);
  } else {
    const stored = Uint8Array.from(volume.ciphertextOf(sector));
    stored.set(blockOf(volume.history(sector)[edit.version! - 1]!.ciphertext, edit.block!), edit.block! * BLOCK_BYTES);
    volume.setCiphertext(sector, stored);
  }
  const read = volume.read(sector);
  return report(STATUS[read.status] as 'NO_EFFECT' | 'SUCCEEDS_CLEANLY' | 'CORRUPTED_UNDETECTED', read.changedBlocks.length);
}

/** The same edits on the stored bytes of the EME2 exhibit. The sector number is the associated data. */
function runEme2({ sector, versions, edit }: Case): Outcome<OutcomeCode> {
  const cipher = createEme2Cipher({ aes: randomBytes(16), ecbMask: randomBytes(16), adMask: randomBytes(16) });
  const ad = sequenceNumberToBlock(BigInt(sector));
  const texts = versions.map(toSector);
  const images = texts.map((text) => cipher.encrypt(ad, text));
  let stored = Uint8Array.from(images[images.length - 1]!);
  if (edit.kind === 'flip_bit') stored[edit.block! * BLOCK_BYTES + randomBelow(BLOCK_BYTES)]! ^= 1 << randomBelow(8);
  else if (edit.kind === 'move_sector') stored = Uint8Array.from(cipher.encrypt(sequenceNumberToBlock(BigInt(edit.from_sector!)), toSector(randomFields())));
  else if (edit.kind === 'restore_sector') stored = Uint8Array.from(images[edit.version! - 1]!);
  else stored.set(blockOf(images[edit.version! - 1]!, edit.block!), edit.block! * BLOCK_BYTES);
  return compare(cipher.decrypt(ad, stored), texts);
}

/** The records of act 5. Only the third stage has a version and a version store. */
async function runGcm({ mode, sector, versions, edit, version_store }: Case): Promise<Outcome<OutcomeCode>> {
  const stage = mode === 'AES-GCM' ? 'sector-aad' : 'sector-and-version-aad';
  const key = await importGcmKey(randomBytes(16));
  const texts = versions.map(toSector);
  const records: SectorRecord[] = [];
  for (const [place, text] of texts.entries()) records.push(await sealSector(key, stage, sector, place + 1, text));
  const newest = records[records.length - 1]!;
  let found: SectorRecord = { ...newest, sealed: Uint8Array.from(newest.sealed) };
  if (edit.kind === 'flip_bit') found.sealed[edit.block! * BLOCK_BYTES + randomBelow(BLOCK_BYTES)]! ^= 1 << randomBelow(8);
  else if (edit.kind === 'move_sector') found = await sealSector(key, stage, edit.from_sector!, 1, toSector(randomFields()));
  else if (edit.kind === 'restore_sector') found = records[edit.version! - 1]!;
  else found.sealed.set(blockOf(records[edit.version! - 1]!.sealed, edit.block!), edit.block! * BLOCK_BYTES);

  const opened = await openSector(key, stage, sector, found);
  if (!opened.ok) return { answer: opened.code, why: WHY.BAD_TAG, evidence: { code: opened.code } };
  // An attacker who owns the version store sets it back to the version that is now on the disk.
  const expected = version_store === 'attacker' ? opened.version : newest.version;
  if (version_store !== null && opened.version < expected) {
    return {
      answer: 'STALE_VERSION',
      why: `The tag verified, but the record has version ${opened.version} and the protected store expects version ${expected}.`,
      evidence: { record_version: opened.version, expected_version: expected },
    };
  }
  return compare(opened.plaintext, texts);
}

/** One fresh game for the browser Challenge. */
export function createWhoNoticesGame(cases: readonly Case[] = drawCases()): StudentGame<OutcomeCode[]> {
  return createScenarioGame(rules, {
    info: { cases: cases.map((one) => ({ ...one, versions: one.versions.map((fields) => [...fields]), edit: { ...one.edit } })) },
    names: cases.map((_, place) => `edit ${place + 1}`),
    run: async () => {
      const outcomes: Outcome<OutcomeCode>[] = [];
      for (const one of cases) outcomes.push(await runCase(one));
      return outcomes;
    },
  });
}
