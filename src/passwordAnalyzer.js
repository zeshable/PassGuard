
import zxcvbn from 'zxcvbn';

export const MAX_PASSWORD_LENGTH = 128;

const STRENGTH_LABELS = [
  'Very weak',
  'Weak',
  'Moderate',
  'Strong',
  'Very strong'
];

const PATTERN_LABELS = {
  dictionary: 'Dictionary word or common password',
  spatial: 'Keyboard pattern',
  repeat: 'Repeated characters or sequences',
  sequence: 'Predictable character sequence',
  regex: 'Predictable format',
  date: 'Date or year pattern'
};

export function analyzePassword(password) {
  if (typeof password !== 'string') {
    throw new TypeError('Password must be a string.');
  }

  const length = [...password].length;

  if (length === 0) {
    throw new Error('Please enter a password.');
  }

  if (length > MAX_PASSWORD_LENGTH) {
    throw new Error(
      `Password must not exceed ${MAX_PASSWORD_LENGTH} characters.`
    );
  }

  // Identify Unicode character categories.
  const hasLowercase = /\p{Ll}/u.test(password);
  const hasUppercase = /\p{Lu}/u.test(password);
  const hasNumbers = /\p{Nd}/u.test(password);
  const hasSpecialCharacters = /[\p{P}\p{S}]/u.test(password);
  const hasWhitespace = /\s/u.test(password);

  const characterTypes = [
    hasLowercase,
    hasUppercase,
    hasNumbers,
    hasSpecialCharacters
  ].filter(Boolean).length;

  // Estimate password guessability locally.
  const estimation = zxcvbn(password);

  // Identify recognized patterns without returning
  // the actual password or matched password fragments.
  const patterns = new Set();

  for (const match of estimation.sequence) {
    if (Object.hasOwn(PATTERN_LABELS, match.pattern)) {
      patterns.add(PATTERN_LABELS[match.pattern]);
    }

    if (match.pattern === 'dictionary' && match.l33t) {
      patterns.add('Predictable character substitutions');
    }

    if (match.pattern === 'dictionary' && match.reversed) {
      patterns.add('Reversed dictionary word');
    }
  }

  if (/(.)\1{3,}/su.test(password)) {
    patterns.add('Repeated characters or sequences');
  }

  const recommendations = new Set();

  if (length < 15) {
    recommendations.add(
      'Consider using at least 15 characters.'
    );
  }

  if (estimation.feedback.warning) {
    recommendations.add(estimation.feedback.warning);
  }

  for (const suggestion of estimation.feedback.suggestions) {
    recommendations.add(suggestion);
  }

  if (patterns.size > 0) {
    recommendations.add(
      'Avoid predictable words, dates, and repeated patterns.'
    );
  }

  if (estimation.score < 3) {
    recommendations.add(
      'Consider a randomly generated password or passphrase.'
    );
  }

  recommendations.add(
    'Use a unique password for every account.'
  );

  recommendations.add(
    'Enable multi-factor authentication whenever possible.'
  );

  const times = estimation.crack_times_display;

  return {
    length,
    hasLowercase,
    hasUppercase,
    hasNumbers,
    hasSpecialCharacters,
    hasWhitespace,
    characterTypes,

    score: estimation.score,
    strength: STRENGTH_LABELS[estimation.score],

    guesses: estimation.guesses,
    guessesLog10: estimation.guesses_log10,

    patterns: [...patterns],
    recommendations: [...recommendations],

    crackTimes: {
      onlineThrottled:
        times.online_throttling_100_per_hour,

      onlineUnthrottled:
        times.online_no_throttling_10_per_second,

      offlineSlowHash:
        times.offline_slow_hashing_1e4_per_second,

      offlineFastHash:
        times.offline_fast_hashing_1e10_per_second
    }
  };
}
