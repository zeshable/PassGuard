
import {
  describe,
  it,
  expect,
  vi
} from 'vitest';

import {
  generatePassword,
  secureRandomInt,
  CHARACTER_SETS,
  MIN_GENERATOR_LENGTH,
  MAX_GENERATOR_LENGTH
} from './passwordGenerator.js';

describe('PassGuard password generator', () => {
  it('generates a 24-character password by default', () => {
    const password = generatePassword();

    expect(password.length).toBe(24);
  });

  it('supports custom password lengths', () => {
    const password = generatePassword({
      length: 32
    });

    expect(password.length).toBe(32);
  });

  it('supports the minimum password length', () => {
    const password = generatePassword({
      length: MIN_GENERATOR_LENGTH
    });

    expect(password.length).toBe(
      MIN_GENERATOR_LENGTH
    );
  });

  it('supports the maximum password length', () => {
    const password = generatePassword({
      length: MAX_GENERATOR_LENGTH
    });

    expect(password.length).toBe(
      MAX_GENERATOR_LENGTH
    );
  });

  it('includes every enabled character category', () => {
    const password = generatePassword();

    expect(password).toMatch(/[a-z]/);
    expect(password).toMatch(/[A-Z]/);
    expect(password).toMatch(/[0-9]/);

    expect(
      [...password].some(character =>
        CHARACTER_SETS.symbols.includes(character)
      )
    ).toBe(true);
  });

  it('generates lowercase-only passwords', () => {
    const password = generatePassword({
      lowercase: true,
      uppercase: false,
      numbers: false,
      symbols: false
    });

    expect(password).toMatch(/^[a-z]+$/);
  });

  it('generates uppercase-only passwords', () => {
    const password = generatePassword({
      lowercase: false,
      uppercase: true,
      numbers: false,
      symbols: false
    });

    expect(password).toMatch(/^[A-Z]+$/);
  });

  it('generates numbers-only passwords', () => {
    const password = generatePassword({
      lowercase: false,
      uppercase: false,
      numbers: true,
      symbols: false
    });

    expect(password).toMatch(/^[0-9]+$/);
  });

  it('generates symbols-only passwords', () => {
    const password = generatePassword({
      lowercase: false,
      uppercase: false,
      numbers: false,
      symbols: true
    });

    expect(
      [...password].every(character =>
        CHARACTER_SETS.symbols.includes(character)
      )
    ).toBe(true);
  });

  it('rejects disabled character categories', () => {
    const password = generatePassword({
      lowercase: true,
      uppercase: true,
      numbers: false,
      symbols: false
    });

    expect(password).toMatch(/^[a-zA-Z]+$/);
  });

  it('rejects passwords below the minimum length', () => {
    expect(() =>
      generatePassword({ length: 15 })
    ).toThrow(RangeError);
  });

  it('rejects passwords above the maximum length', () => {
    expect(() =>
      generatePassword({ length: 129 })
    ).toThrow(RangeError);
  });

  it('rejects non-integer password lengths', () => {
    expect(() =>
      generatePassword({ length: 24.5 })
    ).toThrow(RangeError);
  });

  it('rejects an empty character pool', () => {
    expect(() =>
      generatePassword({
        lowercase: false,
        uppercase: false,
        numbers: false,
        symbols: false
      })
    ).toThrow();
  });

  it('generates random integers within the requested range', () => {
    for (let i = 0; i < 100; i++) {
      const result = secureRandomInt(62);

      expect(Number.isInteger(result)).toBe(true);
      expect(result).toBeGreaterThanOrEqual(0);
      expect(result).toBeLessThan(62);
    }
  });

  it('rejects invalid random integer ranges', () => {
    expect(() => secureRandomInt(0)).toThrow();
    expect(() => secureRandomInt(257)).toThrow();
    expect(() => secureRandomInt(2.5)).toThrow();
  });

  it('rejects random bytes that would introduce modulo bias', () => {
    const mockRandom = vi
      .spyOn(crypto, 'getRandomValues')
      .mockImplementationOnce(array => {
        array[0] = 255;
        return array;
      })
      .mockImplementationOnce(array => {
        array[0] = 17;
        return array;
      });

    try {
      expect(secureRandomInt(62)).toBe(17);
      expect(mockRandom).toHaveBeenCalledTimes(2);
    } finally {
      mockRandom.mockRestore();
    }
  });
});
