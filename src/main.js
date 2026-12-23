
import './style.css';

import {
  analyzePassword,
  MAX_PASSWORD_LENGTH
} from './passwordAnalyzer.js';

const passwordInput = document.getElementById('password');
const toggleButton = document.getElementById('toggle-password');
const analyzeButton = document.getElementById('analyze-button');
const clearButton = document.getElementById('clear-button');
const dashboard = document.getElementById('analysis-dashboard');
const status = document.getElementById('status');

const strengthColors = [
  '#ef4444',
  '#f97316',
  '#eab308',
  '#22c55e',
  '#10b981'
];

function setText(id, value) {
  document.getElementById(id).textContent = value;
}

function renderList(id, items) {
  const list = document.getElementById(id);

  list.replaceChildren();

  for (const item of items) {
    const listItem = document.createElement('li');
    listItem.textContent = item;
    list.appendChild(listItem);
  }
}

function formatGuesses(guesses) {
  if (guesses < 1000000) {
    return Math.round(guesses).toLocaleString('en-US');
  }

  return guesses.toExponential(2);
}

function yesOrNo(value) {
  return value ? 'Yes' : 'No';
}

function resetResults() {
  dashboard.hidden = true;
  status.textContent = '';
}

function renderAnalysis(analysis) {
  dashboard.hidden = false;

  // Strength meter
  setText('strength-label', analysis.strength);
  setText('strength-score', `${analysis.score}/4`);

  const strengthBar = document.getElementById('strength-bar');
  const strengthLabel = document.getElementById('strength-label');

  strengthBar.style.width =
    `${(analysis.score + 1) * 20}%`;

  strengthBar.style.backgroundColor =
    strengthColors[analysis.score];

  strengthLabel.style.color =
    strengthColors[analysis.score];

  // Password characteristics
  setText('password-length', analysis.length);

  setText(
    'character-types',
    `${analysis.characterTypes}/4`
  );

  setText(
    'estimated-guesses',
    formatGuesses(analysis.guesses)
  );

  renderList('character-list', [
    `Lowercase letters: ${yesOrNo(analysis.hasLowercase)}`,
    `Uppercase letters: ${yesOrNo(analysis.hasUppercase)}`,
    `Numbers: ${yesOrNo(analysis.hasNumbers)}`,
    `Special characters: ${yesOrNo(analysis.hasSpecialCharacters)}`,
    `Whitespace: ${yesOrNo(analysis.hasWhitespace)}`
  ]);

  // Recognized patterns
  renderList(
    'pattern-list',
    analysis.patterns.length > 0
      ? analysis.patterns
      : ['No recognized predictable patterns detected.']
  );

  // Cracking time estimates
  setText(
    'online-throttled',
    analysis.crackTimes.onlineThrottled
  );

  setText(
    'online-unthrottled',
    analysis.crackTimes.onlineUnthrottled
  );

  setText(
    'offline-slow',
    analysis.crackTimes.offlineSlowHash
  );

  setText(
    'offline-fast',
    analysis.crackTimes.offlineFastHash
  );

  // Security recommendations
  renderList(
    'recommendation-list',
    analysis.recommendations
  );

  status.textContent = 'Password analysis complete.';
}

function runAnalysis() {
  const password = passwordInput.value;

  resetResults();

  if (password.length === 0) {
    status.textContent = 'Please enter a password.';
    return;
  }

  if ([...password].length > MAX_PASSWORD_LENGTH) {
    status.textContent =
      `Please use no more than ${MAX_PASSWORD_LENGTH} characters.`;
    return;
  }

  try {
    const analysis = analyzePassword(password);
    renderAnalysis(analysis);
  } catch {
    status.textContent =
      'Unable to analyze this password. Please try another test password.';
  }
}

toggleButton.addEventListener('click', () => {
  const isHidden = passwordInput.type === 'password';

  passwordInput.type = isHidden ? 'text' : 'password';

  toggleButton.textContent = isHidden ? 'Hide' : 'Show';

  toggleButton.setAttribute(
    'aria-pressed',
    String(isHidden)
  );
});

analyzeButton.addEventListener('click', runAnalysis);

passwordInput.addEventListener('keydown', (event) => {
  if (event.key === 'Enter') {
    event.preventDefault();
    runAnalysis();
  }
});

passwordInput.addEventListener('input', resetResults);

clearButton.addEventListener('click', () => {
  passwordInput.value = '';
  passwordInput.type = 'password';

  toggleButton.textContent = 'Show';
  toggleButton.setAttribute('aria-pressed', 'false');

  resetResults();

  passwordInput.focus();
});
