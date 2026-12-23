
import { describe, it, expect } from 'vitest';

import {
  analyzePassword,
  MAX_PASSWORD_LENGTH
} from './passwordAnalyzer.js';

describe('PassGuard password analyzer', () => {
  it('calculates password length correctly', () => {
    const result = analyzePassword('Password123!');

    expect(result.length).toBe(12);
  });

  it('detects all four character categories', () => {
    const result = analyzePassword('Hello123!');

    expect(result.hasLowercase).toBe(true);
    expect(result.hasUppercase).toBe(true);
    expect(result.hasNumbers).toBe(true);
    expect(result.hasSpecialCharacters).toBe(true);
    expect(result.characterTypes).toBe(4);
  });

  it('detects lowercase-only passwords', () => {
    const result = analyzePassword('hello');

    expect(result.hasLowercase).toBe(true);
    expect(result.hasUppercase).toBe(false);
    expect(result.hasNumbers).toBe(false);
    expect(result.characterTypes).toBe(1);
  });

  it('supports Unicode character categories', () => {
    const result = analyzePassword('Éé٣🔒');

    expect(result.length).toBe(4);
    expect(result.hasUppercase).toBe(true);
    expect(result.hasLowercase).toBe(true);
    expect(result.hasNumbers).toBe(true);
    expect(result.hasSpecialCharacters).toBe(true);
  });

  it('detects whitespace', () => {
    const result = analyzePassword('hello world');

    expect(result.hasWhitespace).toBe(true);
  });

  it('identifies a common dictionary password', () => {
    const result = analyzePassword('password');

    expect(result.score).toBeLessThanOrEqual(1);

    expect(result.patterns).toContain(
      'Dictionary word or common password'
    );
  });

  it('detects repeated characters', () => {
    const result = analyzePassword('aaaaaaaaaaaa');

    expect(result.patterns).toContain(
      'Repeated characters or sequences'
    );
  });

  it('rates a less predictable password above a common password', () => {
    const weak = analyzePassword('password');

    const stronger = analyzePassword(
      'kR8!vQ2#zM7@xL9'
    );

    expect(stronger.score).toBeGreaterThan(weak.score);
  });

  it('returns a valid strength score', () => {
    const result = analyzePassword('Example123!');

    expect(Number.isInteger(result.score)).toBe(true);
    expect(result.score).toBeGreaterThanOrEqual(0);
    expect(result.score).toBeLessThanOrEqual(4);
  });

  it('provides estimated guesses', () => {
    const result = analyzePassword('Example123!');

    expect(Number.isFinite(result.guesses)).toBe(true);
    expect(result.guesses).toBeGreaterThan(0);
  });

  it('provides all four cracking time estimates', () => {
    const result = analyzePassword('Example123!');

    expect(result.crackTimes).toEqual({
      onlineThrottled: expect.any(String),
      onlineUnthrottled: expect.any(String),
      offlineSlowHash: expect.any(String),
      offlineFastHash: expect.any(String)
    });
  });

  it('recommends longer passwords when appropriate', () => {
    const result = analyzePassword('abc');

    expect(result.recommendations).toContain(
      'Consider using at least 15 characters.'
    );
  });

  it('does not return the raw password', () => {
    const password = 'UniqueTest!938472';

    const result = analyzePassword(password);

    expect(result).not.toHaveProperty('password');
    expect(result).not.toHaveProperty('sequence');

    expect(JSON.stringify(result)).not.toContain(password);
  });

  it('rejects empty passwords', () => {
    expect(() => analyzePassword('')).toThrow();
  });

  it('rejects invalid input types', () => {
    expect(() => analyzePassword(null)).toThrow(TypeError);
    expect(() => analyzePassword(123)).toThrow(TypeError);
  });

  it('rejects passwords exceeding the analysis limit', () => {
    const password = 'a'.repeat(MAX_PASSWORD_LENGTH + 1);

    expect(() => analyzePassword(password)).toThrow();
  });
});
