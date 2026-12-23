
import './style.css';

const passwordInput = document.getElementById('password');
const toggleButton = document.getElementById('toggle-password');
const analyzeButton = document.getElementById('analyze-button');
const results = document.getElementById('results');

toggleButton.addEventListener('click', () => {
  if (passwordInput.type === 'password') {
    passwordInput.type = 'text';
    toggleButton.textContent = 'Hide';
  } else {
    passwordInput.type = 'password';
    toggleButton.textContent = 'Show';
  }
});

analyzeButton.addEventListener('click', () => {
  const password = passwordInput.value;

  if (password.length === 0) {
    results.textContent = 'Please enter a password.';
    return;
  }

  results.textContent =
    `Password length: ${password.length} UTF-16 code units.`;
});
