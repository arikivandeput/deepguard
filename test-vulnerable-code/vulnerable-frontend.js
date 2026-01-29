/**
 * TEST FILE - Intentionally Vulnerable Frontend Code
 * This file contains security anti-patterns for testing the scanner.
 * DO NOT USE IN PRODUCTION!
 */

// VULNERABILITY: XSS via innerHTML
function displayUserContent(content) {
  document.getElementById('output').innerHTML = content;
}

// VULNERABILITY: document.write
function renderPage(html) {
  document.write(html);
}

// VULNERABILITY: eval usage
function processData(jsonString) {
  const data = eval('(' + jsonString + ')');
  return data;
}

// VULNERABILITY: javascript: protocol
function createLink(url) {
  const link = document.createElement('a');
  link.href = 'javascript:alert(1)';
  return link;
}

// VULNERABILITY: DOM-based XSS
function processUrl() {
  const param = location.hash.substring(1);
  document.getElementById('welcome').innerHTML = 'Hello ' + param;
}

// VULNERABILITY: Insecure cookie
function setUserCookie(userId) {
  document.cookie = 'user_id=' + userId;
}

// VULNERABILITY: postMessage without origin check
window.addEventListener('message', function(event) {
  // No origin check!
  const data = event.data;
  processData(data);
});

// VULNERABILITY: Using URL parameters directly
function loadContent() {
  const url = document.URL;
  const content = document.referrer;
  document.getElementById('content').innerHTML = content;
}
