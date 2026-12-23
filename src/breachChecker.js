
const API_URL = 'https://api.pwnedpasswords.com/range/';
const REQUEST_TIMEOUT = 10000;
const MAX_PASSWORD_LENGTH = 128;

// Generate a SHA-1 hash locally.
export async function hashPassword(password) {
  if (typeof password !== 'string') {
    throw new TypeError('Password must be a string.');
  }

  if (password.length === 0) {
    throw new Error('Password cannot be empty.');
  }

  if ([...password].length > MAX_PASSWORD_LENGTH) {
    throw new Error('Password exceeds the analysis limit.');
  }

  const encoder = new TextEncoder();
  const data = encoder.encode(password);

  const hashBuffer = await crypto.subtle.digest(
    'SHA-1',
    data
  );

  const hashArray = Array.from(
    new Uint8Array(hashBuffer)
  );

  return hashArray
    .map(byte => byte.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
}

// Search returned hash suffixes for an exact match.
export function findBreachCount(responseText, suffix) {
  if (!/^[A-F0-9]{35}$/.test(suffix)) {
    throw new Error('Invalid hash suffix.');
  }

  const lines = responseText.trim().split(/\r?\n/);

  let breachCount = 0;

  for (const line of lines) {
    const match = /^([A-F0-9]{35}):(\d+)$/i.exec(line);

    if (!match) {
      throw new Error('Invalid breach database response.');
    }

    const returnedSuffix = match[1].toUpperCase();
    const count = Number(match[2]);

    if (!Number.isSafeInteger(count)) {
      throw new Error('Invalid breach count.');
    }

    if (returnedSuffix === suffix) {
      breachCount = count;
    }
  }

  return breachCount;
}

// Check whether a password appears in breach data.
export async function checkPasswordBreach(
  password,
  { signal } = {}
) {
  const hash = await hashPassword(password);

  const prefix = hash.slice(0, 5);
  const suffix = hash.slice(5);

  const controller = new AbortController();

  const cancelRequest = () => controller.abort();

  if (signal?.aborted) {
    controller.abort();
  } else {
    signal?.addEventListener(
      'abort',
      cancelRequest,
      { once: true }
    );
  }

  const timeout = setTimeout(
    () => controller.abort(),
    REQUEST_TIMEOUT
  );

  try {
    const response = await fetch(
      `${API_URL}${prefix}`,
      {
        method: 'GET',
        headers: {
          'Add-Padding': 'true'
        },
        credentials: 'omit',
        cache: 'no-store',
        referrerPolicy: 'no-referrer',
        redirect: 'error',
        signal: controller.signal
      }
    );

    if (!response.ok) {
      throw new Error('Breach database unavailable.');
    }

    const responseText = await response.text();

    const count = findBreachCount(
      responseText,
      suffix
    );

    return {
      status: count > 0 ? 'compromised' : 'not-found',
      compromised: count > 0,
      count
    };

  } catch {
    return {
      status: 'unknown',
      compromised: null,
      count: null
    };

  } finally {
    clearTimeout(timeout);

    signal?.removeEventListener(
      'abort',
      cancelRequest
    );
  }
}
