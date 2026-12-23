# PassGuard
PassGuard is a browser-based cybersecurity application designed to evaluate password strength, identify predictable password patterns, detect known breach exposure, and generate cryptographically secure passwords.

The application emphasizes privacy-preserving security analysis, secure random number generation, defensive programming, and performance optimization.

**[Live Demo](https://zeshable.github.io/PassGuard/)**

## Features

### Advanced Password Analysis

- Password strength scoring on a scale of 0–4.
- Estimated password cracking times across four attack scenarios.
- Dictionary word and common password detection.
- Keyboard pattern and predictable sequence recognition.
- Repeated character and date pattern detection.
- Unicode character classification.
- Personalized password security recommendations.

### Privacy-Preserving Breach Detection

- Integration with the Have I Been Pwned Pwned Passwords API.
- Local SHA-1 hashing using the Web Crypto API.
- K-anonymity-based password lookup.
- Transmission of only the first five hexadecimal characters of the password hash.
- Local comparison of returned hash suffixes.
- API response padding, request cancellation, and timeout handling.
- Separate classifications for compromised passwords, unmatched passwords, and unavailable breach data.

### Secure Password Generation

- Cryptographically secure randomness using crypto.getRandomValues().
- Configurable password lengths from 16 to 128 characters.
- Customizable lowercase, uppercase, numeric, and symbol categories.
- Rejection sampling to prevent modulo bias.
- Enforcement of all enabled character categories.
- Clipboard integration and direct password analysis.

## Security Architecture

### Client-Side Processing

Password strength analysis and password generation are performed locally in the browser. PassGuard does not implement password storage, user accounts, or a backend database.

### K-Anonymity

When a user explicitly requests a breach check:

1. The password is hashed locally using SHA-1.
2. The first five hexadecimal characters of the hash are extracted.
3. The hash prefix is sent to the Pwned Passwords API over HTTPS.
4. The API returns matching hash suffixes and breach counts.
5. PassGuard compares the remaining 35 hash characters locally.
6. The application displays the breach exposure result.

Neither the plaintext password nor its complete hash is transmitted by the application.

SHA-1 is used solely for compatibility with the Pwned Passwords API, not for secure password storage.

### Cryptographically Secure Randomness

PassGuard uses the Web Crypto API instead of Math.random() for password generation.

Rejection sampling eliminates modulo bias when selecting characters. Generated candidates that do not contain every enabled character category are discarded and regenerated.

### Defensive Programming

- Input validation and password length restrictions.
- Safe DOM manipulation using textContent.
- Validation of external API responses.
- Network request timeout handling.
- AbortController-based request cancellation.
- Request versioning to prevent outdated analysis results.
- Graceful handling of network and clipboard failures.

## Technology Stack

| Technology | Purpose |
|---|---|
| JavaScript (ES Modules) | Application logic |
| HTML5 | Application structure |
| CSS3 | Responsive user interface |
| Web Crypto API | Hashing and secure randomness |
| zxcvbn | Password strength estimation |
| Pwned Passwords API | Known breach detection |
| Vite | Development and production builds |
| Vitest | Automated unit testing |
| Git and GitHub | Version control |

## Learning Objectives

This project was developed to explore practical cybersecurity and software engineering concepts, including:

- Password security and authentication.
- Cryptographic hashing.
- K-anonymity and privacy-preserving API integration.
- Cryptographically secure random number generation.
- Rejection sampling and modulo bias prevention.
- Defensive programming and input validation.
- Asynchronous JavaScript and race condition prevention.
- Automated security testing.
- Software supply chain security.
- Frontend performance optimization.

## Acknowledgments

- [Have I Been Pwned](https://haveibeenpwned.com/Passwords)
- [zxcvbn](https://github.com/dropbox/zxcvbn)
- [Web Crypto API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API)
- [Vite](https://vite.dev/)
- [Vitest](https://vitest.dev/)

## License

See the LICENSE file for licensing information.

