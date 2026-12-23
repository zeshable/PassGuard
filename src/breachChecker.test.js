
import {
  describe,
  it,
  expect,
  vi,
  afterEach
} from 'vitest';

import {
  hashPassword,
  findBreachCount,
  checkPasswordBreach
} from './breachChecker.js';

const KNOWN_HASH =
  '5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8';

const KNOWN_SUFFIX = KNOWN_HASH.slice(5);

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('PassGuard breach checker', () => {
  it('generates the correct SHA-1 hash', async () => {
    const hash = await hashPassword('password');

    expect(hash).toBe(KNOWN_HASH);
  });

  it('generates a 40-character hexadecimal hash', async () => {
    const hash = await hashPassword('Example123!');

    expect(hash).toMatch(/^[A-F0-9]{40}$/);
  });

  it('rejects empty passwords', async () => {
    await expect(hashPassword('')).rejects.toThrow();
  });

  it('rejects invalid input types', async () => {
    await expect(hashPassword(null)).rejects.toThrow();
  });

  it('finds a matching hash suffix', () => {
    const response = `${KNOWN_SUFFIX}:500`;

    expect(
      findBreachCount(response, KNOWN_SUFFIX)
    ).toBe(500);
  });

  it('returns zero when no suffix matches', () => {
    const response = `${'B'.repeat(35)}:100`;

    expect(
      findBreachCount(response, KNOWN_SUFFIX)
    ).toBe(0);
  });

  it('ignores zero-count padding entries', () => {
    const response = `${KNOWN_SUFFIX}:0`;

    expect(
      findBreachCount(response, KNOWN_SUFFIX)
    ).toBe(0);
  });

  it('rejects malformed API responses', () => {
    expect(() =>
      findBreachCount('invalid response', KNOWN_SUFFIX)
    ).toThrow();
  });

  it('sends only the hash prefix to the API', async () => {
    const mockFetch = vi.fn().mockResolvedValue({
      ok: true,
      text: async () => `${KNOWN_SUFFIX}:500`
    });

    vi.stubGlobal('fetch', mockFetch);

    const result = await checkPasswordBreach(
      'password'
    );

    expect(mockFetch).toHaveBeenCalledWith(
      'https://api.pwnedpasswords.com/range/5BAA6',
      expect.objectContaining({
        method: 'GET',
        headers: {
          'Add-Padding': 'true'
        }
      })
    );

    expect(result).toEqual({
      status: 'compromised',
      compromised: true,
      count: 500
    });
  });

  it('returns not-found for an unmatched password', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: true,
        text: async () => `${'B'.repeat(35)}:100`
      })
    );

    const result = await checkPasswordBreach(
      'password'
    );

    expect(result.status).toBe('not-found');
    expect(result.compromised).toBe(false);
    expect(result.count).toBe(0);
  });

  it('handles unavailable API responses', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: false,
        status: 503
      })
    );

    const result = await checkPasswordBreach(
      'password'
    );

    expect(result.status).toBe('unknown');
    expect(result.compromised).toBeNull();
  });

  it('handles network failures', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockRejectedValue(
        new Error('Network unavailable')
      )
    );

    const result = await checkPasswordBreach(
      'password'
    );

    expect(result.status).toBe('unknown');
    expect(result.count).toBeNull();
  });
});
