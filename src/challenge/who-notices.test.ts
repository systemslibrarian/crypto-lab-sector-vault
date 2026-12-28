import { describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/edits.json';
import type { OutcomeCode } from '../volume/comparison.js';
import { allowed, createWhoNoticesGame, drawCases, readCase, runCase, type Case } from './who-notices';

/** Edits with outcomes worked out by hand. The Python kit reproduces the same file. */
const byHand = fixture.cases.map((one) => ({ why: one.why, case: one.case as Case, answer: one.answer as OutcomeCode }));

/** A student's program, written again here from the rules of the game. */
const judge = ({ mode, versions, edit, version_store }: Case, aTagStopsOldSectors = false): OutcomeCode => {
  const texts = versions.map((fields) => fields.join('|'));
  const latest = texts.at(-1);
  const old = texts[(edit.version ?? 1) - 1]!;
  const hasTag = mode.startsWith('AES-GCM');
  let read: string;
  if (edit.kind === 'restore_sector') {
    if (version_store === 'protected' || (aTagStopsOldSectors && hasTag)) return 'STALE_VERSION';
    read = old;
  } else if (hasTag) {
    return 'BAD_TAG';
  } else if (edit.kind === 'copy_block') {
    // XTS puts one old field into the latest text. EME2 gives noise, unless the bytes were the same.
    const mixed = versions.at(-1)!.map((field, block) => (block === edit.block ? versions[edit.version! - 1]![block]! : field)).join('|');
    read = mode === 'XTS-AES' ? mixed : old === latest ? old : 'noise';
  } else {
    read = 'noise';
  }
  if (read === latest) return 'NO_EFFECT';
  return texts.includes(read) ? 'SUCCEEDS_CLEANLY' : 'CORRUPTED_UNDETECTED';
};

describe('What does the read return Challenge', () => {
  it('reproduces every edit that was worked out by hand, with the real ciphers', async () => {
    expect(byHand).toHaveLength(12);
    for (const { why, case: one, answer } of byHand) {
      expect((await runCase(one)).answer, why).toBe(answer);
      expect(readCase(one).right, why).toBe(answer);
      expect(judge(one), why).toBe(answer);
    }
  });

  it('gives the program the edits and the texts, and nothing about the outcome', async () => {
    const cases = byHand.slice(0, 8).map((one) => one.case);
    expect(await createWhoNoticesGame(cases).oracles.info!(null)).toEqual({ cases });
  });

  it('is won in fresh games by the right rules, and never by a rule that lets the tag stop an old sector', async () => {
    for (let trial = 0; trial < 20; trial += 1) {
      const cases = drawCases();
      const game = createWhoNoticesGame(cases);
      expect(await game.finish(game.parseResult(cases.map((one) => judge(one))))).toMatchObject({
        won: true,
        title: 'All 8 predictions are right',
      });
      const careless = createWhoNoticesGame(cases);
      const lost = await careless.finish(careless.parseResult(cases.map((one) => judge(one, true))));
      expect(lost.won).toBe(false);
      expect(lost.detail).toMatch(/^Your program predicted STALE_VERSION\. The read returned .*, and no error\./);
    }
  });

  it('draws only allowed lists of outcomes, and all seven careless rules fail every time', () => {
    const lists = new Set<string>();
    for (let draw = 0; draw < 1500; draw += 1) {
      const cases = drawCases();
      const readings = cases.map(readCase);
      const right = readings.map((one) => one.right);
      expect(cases.map((one) => judge(one))).toEqual(right);
      expect(allowed(right)).toBe(true);
      const careless = Object.keys(readings[0]!.careless) as (keyof (typeof readings)[0]['careless'])[];
      expect(careless).toHaveLength(7);
      for (const rule of careless) expect(readings.map((one) => one.careless[rule]), rule).not.toEqual(right);
      lists.add(right.join());
    }
    // 1,500 fair draws from 21,840 lists repeat a list about 50 times.
    expect(lists.size).toBeGreaterThan(1400);
  }, 60_000);

  it('says what the read returned, and what the version store said', async () => {
    const versions = [['ACCT 4417', 'BALANCE 100', 'HOLD NONE', 'LIMIT 50'], ['ACCT 4417', 'BALANCE 900', 'HOLD NONE', 'LIMIT 50']];
    const why = async (change: Partial<Case>): Promise<string> =>
      (await runCase({ mode: 'AES-GCM + version', sector: 7, versions, edit: { kind: 'restore_sector', version: 1 }, version_store: 'protected', ...change })).why;
    expect(await why({})).toBe('The tag verified, but the record has version 1 and the protected store expects version 2.');
    expect(await why({ version_store: 'attacker' })).toBe('The read returned the complete text of an older version, and no error.');
    expect(await why({ edit: { kind: 'flip_bit', block: 0 } })).toBe('The tag did not verify, so the read stopped with an error and returned nothing.');
    expect(await why({ mode: 'XTS-AES', version_store: null, edit: { kind: 'copy_block', version: 1, block: 0 } })).toBe('The read returned exactly the latest text, and no error.');
    expect(await why({ mode: 'XTS-AES', version_store: null, edit: { kind: 'flip_bit', block: 0 } })).toBe(
      'The read returned a text that was never written to this sector (1 of 32 blocks differ from the latest text), and no error.',
    );
  });
});
