
import './style.css';

import {
  MAX_PASSWORD_LENGTH
} from './config.js';

import {
  checkPasswordBreach
} from './breachChecker.js';

import {
  generatePassword
} from './passwordGenerator.js';

// DOM references
const passwordInput = document.getElementById('password');
const toggleButton = document.getElementById('toggle-password');
const analyzeButton = document.getElementById('analyze-button');
const breachButton = document.getElementById('breach-button');
const clearButton = document.getElementById('clear-button');

const dashboard = document.getElementById('analysis-dashboard');
const status = document.getElementById('status');

const breachResult = document.getElementById('breach-result');
const breachLabel = document.getElementById('breach-label');

const lengthInput = document.getElementById('generator-length');
const lengthValue = document.getElementById('length-value');

const generateButton = document.getElementById('generate-button');
const generatedResult = document.getElementById('generated-result');
const generatedPassword = document.getElementById('generated-password');

const copyButton = document.getElementById('copy-button');
const usePasswordButton = document.getElementById('use-password-button');

const generatorStatus = document.getElementById('generator-status');

const strengthColors = [
  '#ef4444',
  '#f97316',
  '#eab308',
  '#22c55e',
  '#10b981'
];

// Application state
let activeBreachController = null;
let analyzerPromise = null;
let analysisRequestId = 0;
let generatorRevision = 0;

// Load the analysis engine only when needed.
function loadAnalyzer() {
  if (!analyzerPromise) {
    analyzerPromise = import('./passwordAnalyzer.js')
      .catch(error => {
        analyzerPromise = null;
        throw error;
      });
  }

  return analyzerPromise;
}

// Safely update text content.
function setText(id, value) {
  document.getElementById(id).textContent = value;
}

// Safely render a list.
function renderList(id, items) {
  const list = document.getElementById(id);

  list.replaceChildren();

  for (const item of items) {
    const element = document.createElement('li');

    element.textContent = item;
    list.appendChild(element);
  }
}

// Format estimated guesses.
function formatGuesses(guesses) {
  if (guesses < 1000000) {
    return Math.round(guesses).toLocaleString();
  }

  return guesses.toExponential(2);
}

function yesOrNo(value) {
  return value ? 'Yes' : 'No';
}

// Validate password input.
function validatePassword(password) {
  if (password.length === 0) {
    status.textContent = 'Please enter a password.';
    return false;
  }

  if ([...password].length > MAX_PASSWORD_LENGTH) {
    status.textContent =
      `Password cannot exceed ${MAX_PASSWORD_LENGTH} characters.`;

    return false;
  }

  return true;
}

// Cancel outdated password analysis.
function cancelAnalysis() {
  analysisRequestId++;

  analyzeButton.disabled = false;
  analyzeButton.textContent = 'Analyze Password';
}

// Cancel any active breach request.
function cancelBreachRequest() {
  if (activeBreachController) {
    activeBreachController.abort();
    activeBreachController = null;
  }

  breachButton.disabled = false;
  breachButton.textContent = 'Check Breaches';
}

// Reset analysis and breach results.
function resetResults() {
  cancelAnalysis();
  cancelBreachRequest();

  dashboard.hidden = true;
  breachResult.hidden = true;

  breachLabel.textContent = '';
  breachLabel.className = 'breach-label';

  setText('breach-description', '');

  status.textContent = '';
}

// Display strength analysis.
function renderAnalysis(result) {
  dashboard.hidden = false;

  setText('strength-label', result.strength);
  setText('strength-score', `${result.score}/4`);

  const strengthBar =
    document.getElementById('strength-bar');

  strengthBar.style.width =
    `${(result.score + 1) * 20}%`;

  strengthBar.style.backgroundColor =
    strengthColors[result.score];

  document.getElementById('strength-label')
    .style.color = strengthColors[result.score];

  setText('password-length', result.length);

  setText(
    'character-types',
    `${result.characterTypes}/4`
  );

  setText(
    'estimated-guesses',
    formatGuesses(result.guesses)
  );

  renderList('character-list', [
    `Lowercase: ${yesOrNo(result.hasLowercase)}`,
    `Uppercase: ${yesOrNo(result.hasUppercase)}`,
    `Numbers: ${yesOrNo(result.hasNumbers)}`,
    `Special characters: ${yesOrNo(result.hasSpecialCharacters)}`,
    `Whitespace: ${yesOrNo(result.hasWhitespace)}`
  ]);

  renderList(
    'pattern-list',
    result.patterns.length > 0
      ? result.patterns
      : ['No common patterns detected.']
  );

  setText(
    'online-throttled',
    result.crackTimes.onlineThrottled
  );

  setText(
    'online-unthrottled',
    result.crackTimes.onlineUnthrottled
  );

  setText(
    'offline-slow',
    result.crackTimes.offlineSlowHash
  );

  setText(
    'offline-fast',
    result.crackTimes.offlineFastHash
  );

  renderList(
    'recommendation-list',
    result.recommendations
  );

  status.textContent = 'Password analysis complete.';
}

// Run asynchronous local password analysis.
async function runAnalysis() {
  const password = passwordInput.value;

  cancelAnalysis();

  const requestId = analysisRequestId;

  dashboard.hidden = true;
  status.textContent = '';

  if (!validatePassword(password)) {
    return;
  }

  analyzeButton.disabled = true;
  analyzeButton.textContent = 'Analyzing...';

  status.textContent = 'Loading password analysis engine...';

  try {
    const { analyzePassword } = await loadAnalyzer();

    // Ignore outdated analysis requests.
    if (
      requestId !== analysisRequestId ||
      passwordInput.value !== password
    ) {
      return;
    }

    const result = analyzePassword(password);

    renderAnalysis(result);

  } catch {
    if (requestId === analysisRequestId) {
      status.textContent =
        'Unable to analyze this password. Try again or reload the page.';
    }

  } finally {
    if (requestId === analysisRequestId) {
      analyzeButton.disabled = false;
      analyzeButton.textContent = 'Analyze Password';
    }
  }
}

// Render breach detection results.
function renderBreach(result) {
  breachResult.hidden = false;

  breachLabel.className = 'breach-label';

  if (result.status === 'compromised') {
    breachLabel.classList.add('danger');

    breachLabel.textContent =
      'Compromised Password';

    setText(
      'breach-description',
      `This password appears ${result.count.toLocaleString()} times in the breach database. Do not use it.`
    );

  } else if (result.status === 'not-found') {
    breachLabel.classList.add('success');

    breachLabel.textContent = 'No Known Match';

    setText(
      'breach-description',
      'No matching password was found in the database. This does not guarantee that the password is secure.'
    );

  } else {
    breachLabel.classList.add('warning');

    breachLabel.textContent = 'Exposure Unknown';

    setText(
      'breach-description',
      'The breach database could not be checked. Please try again later.'
    );
  }
}

// Run optional external breach lookup.
async function runBreachCheck() {
  const password = passwordInput.value;

  cancelBreachRequest();
  breachResult.hidden = true;

  if (!validatePassword(password)) {
    return;
  }

  const controller = new AbortController();

  activeBreachController = controller;

  breachButton.disabled = true;
  breachButton.textContent = 'Checking...';

  breachResult.hidden = false;
  breachLabel.className = 'breach-label';

  breachLabel.textContent =
    'Checking breach database...';

  setText(
    'breach-description',
    'Sending only the hash prefix.'
  );

  try {
    const result = await checkPasswordBreach(
      password,
      { signal: controller.signal }
    );

    // Ignore outdated requests.
    if (
      controller.signal.aborted ||
      activeBreachController !== controller ||
      passwordInput.value !== password
    ) {
      return;
    }

    renderBreach(result);

  } catch {
    if (activeBreachController === controller) {
      renderBreach({ status: 'unknown' });
    }

  } finally {
    if (activeBreachController === controller) {
      activeBreachController = null;

      breachButton.disabled = false;
      breachButton.textContent = 'Check Breaches';
    }
  }
}

// Reset generated password state.
function resetGeneratedPassword() {
  generatorRevision++;

  generatedPassword.value = '';
  generatedResult.hidden = true;
  generatorStatus.textContent = '';
}

// Generate a secure password.
function runGenerator() {
  resetGeneratedPassword();

  try {
    const password = generatePassword({
      length: Number(lengthInput.value),

      lowercase: document.getElementById(
        'include-lowercase'
      ).checked,

      uppercase: document.getElementById(
        'include-uppercase'
      ).checked,

      numbers: document.getElementById(
        'include-numbers'
      ).checked,

      symbols: document.getElementById(
        'include-symbols'
      ).checked
    });

    generatedPassword.value = password;
    generatedResult.hidden = false;

    generatorStatus.textContent =
      'Secure password generated locally.';

  } catch (error) {
    generatorStatus.textContent = error.message;
  }
}

// Copy generated password with explicit user action.
async function copyGeneratedPassword() {
  const password = generatedPassword.value;
  const revision = generatorRevision;

  if (!password) {
    return;
  }

  try {
    await navigator.clipboard.writeText(password);

    if (revision === generatorRevision) {
      generatorStatus.textContent =
        'Password copied. Your system clipboard may retain it.';
    }

  } catch {
    if (revision === generatorRevision) {
      generatorStatus.textContent =
        'Clipboard unavailable. Select and copy the password manually.';
    }
  }
}

// Transfer generated password to the analyzer.
function useGeneratedPassword() {
  if (!generatedPassword.value) {
    return;
  }

  resetResults();

  passwordInput.value = generatedPassword.value;
  passwordInput.type = 'password';

  toggleButton.textContent = 'Show';
  toggleButton.setAttribute('aria-pressed', 'false');

  runAnalysis();

  passwordInput.focus();
}

// Clear sensitive values from the interface.
function clearAll() {
  passwordInput.value = '';
  passwordInput.type = 'password';

  resetGeneratedPassword();

  toggleButton.textContent = 'Show';
  toggleButton.setAttribute('aria-pressed', 'false');

  resetResults();

  passwordInput.focus();
}

// Event listeners
toggleButton.addEventListener('click', () => {
  const show = passwordInput.type === 'password';

  passwordInput.type = show ? 'text' : 'password';

  toggleButton.textContent = show ? 'Hide' : 'Show';

  toggleButton.setAttribute(
    'aria-pressed',
    String(show)
  );
});

analyzeButton.addEventListener('click', runAnalysis);

breachButton.addEventListener('click', runBreachCheck);

clearButton.addEventListener('click', clearAll);

passwordInput.addEventListener('input', resetResults);

passwordInput.addEventListener('keydown', event => {
  if (event.key === 'Enter' && !analyzeButton.disabled) {
    runAnalysis();
  }
});

lengthInput.addEventListener('input', () => {
  lengthValue.textContent = lengthInput.value;
});

generateButton.addEventListener('click', runGenerator);

copyButton.addEventListener('click', copyGeneratedPassword);

usePasswordButton.addEventListener(
  'click',
  useGeneratedPassword
);

// Invalidate generated passwords when settings change.
document.querySelectorAll(
  '.character-options input, #generator-length'
).forEach(element => {
  element.addEventListener(
    'input',
    resetGeneratedPassword
  );
});
