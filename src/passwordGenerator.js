
export const MIN_GENERATOR_LENGTH = 16;
export const MAX_GENERATOR_LENGTH = 128;

export const CHARACTER_SETS = Object.freeze({
  lowercase: 'abcdefghijklmnopqrstuvwxyz',
  uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  numbers: '0123456789',
  symbols: '!@#$%^&*()-_=+[]{}:,.?'
});

// Generate an unbiased random integer.
export function secureRandomInt(max) {
  if (!Number.isInteger(max) || max < 1 || max > 256) {
    throw new RangeError('Invalid random number range.');
  }

  const limit = 256 - (256 % max);
  const randomByte = new Uint8Array(1);

  do {
    crypto.getRandomValues(randomByte);
  } while (randomByte[0] >= limit);

  return randomByte[0] % max;
}

// Generate a cryptographically secure password.
export function generatePassword({
  length = 24,
  lowercase = true,
  uppercase = true,
  numbers = true,
  symbols = true
} = {}) {
  if (
    !Number.isInteger(length) ||
    length < MIN_GENERATOR_LENGTH ||
    length > MAX_GENERATOR_LENGTH
  ) {
    throw new RangeError(
      `Password length must be between ${MIN_GENERATOR_LENGTH} and ${MAX_GENERATOR_LENGTH}.`
    );
  }

  const selectedSets = [];

  if (lowercase) {
    selectedSets.push(CHARACTER_SETS.lowercase);
  }

  if (uppercase) {
    selectedSets.push(CHARACTER_SETS.uppercase);
  }

  if (numbers) {
    selectedSets.push(CHARACTER_SETS.numbers);
  }

  if (symbols) {
    selectedSets.push(CHARACTER_SETS.symbols);
  }

  if (selectedSets.length === 0) {
    throw new Error(
      'Select at least one character category.'
    );
  }

  const characterPool = selectedSets.join('');

  let password;

  // Reject passwords that omit a selected category.
  do {
    password = '';

    for (let i = 0; i < length; i++) {
      const index = secureRandomInt(
        characterPool.length
      );

      password += characterPool[index];
    }
  } while (
    !selectedSets.every(characterSet =>
      [...password].some(character =>
        characterSet.includes(character)
      )
    )
  );

  return password;
}
