/**
 * DeepGuard - Renderer Process
 *
 * Handles all UI interactions and communicates with the main process
 * via the exposed API from the preload script.
 */

// State
let selectedFolder = null;
let scanResults = null;
let currentSeverityFilter = 'all';
let currentCategoryFilter = 'all';

// DOM Elements
const elements = {
  // Navigation
  navItems: document.querySelectorAll('.nav-item'),
  views: document.querySelectorAll('.view'),

  // Scan View
  browseBtn: document.getElementById('browse-btn'),
  selectedFolder: document.getElementById('selected-folder'),
  scanBtn: document.getElementById('scan-btn'),
  cancelBtn: document.getElementById('cancel-btn'),

  // Progress
  progressSection: document.getElementById('progress-section'),

  // Results
  resultsSummary: document.getElementById('results-summary'),
  summaryCards: document.getElementById('summary-cards'),
  issuesContainer: document.getElementById('issues-container'),
  severityFilterBtns: document.querySelectorAll('.severity-filter'),
  categoryFilterBtns: document.querySelectorAll('.category-filter'),

  // Modal
  modal: document.getElementById('issue-modal'),
  modalTitle: document.getElementById('modal-title'),
  modalBody: document.getElementById('modal-body'),
  modalClose: document.querySelector('.modal-close'),
  modalBackdrop: document.querySelector('.modal-backdrop')
};


// Initialize
document.addEventListener('DOMContentLoaded', () => {
  setupNavigation();
  setupFolderSelection();
  setupScan();
  setupFilters();
  setupModal();
  setupProgressListener();
});

/**
 * Setup navigation between views
 */
function setupNavigation() {
  elements.navItems.forEach(item => {
    item.addEventListener('click', (e) => {
      e.preventDefault();
      const view = item.dataset.view;

      // Update active nav item
      elements.navItems.forEach(nav => nav.classList.remove('active'));
      item.classList.add('active');

      // Show corresponding view
      elements.views.forEach(v => v.classList.remove('active'));
      document.getElementById(`${view}-view`).classList.add('active');
    });
  });
}

/**
 * Setup folder selection
 */
function setupFolderSelection() {
  elements.browseBtn.addEventListener('click', async () => {
    const folder = await window.api.selectFolder();
    if (folder) {
      selectedFolder = folder;
      elements.selectedFolder.textContent = folder;
      elements.selectedFolder.classList.add('selected');
      elements.scanBtn.disabled = false;
    }
  });
}

/**
 * Setup scan functionality
 */
function setupScan() {
  elements.scanBtn.addEventListener('click', startScan);
  elements.cancelBtn.addEventListener('click', cancelScan);
}

/**
 * Start security scan
 */
async function startScan() {
  if (!selectedFolder) return;

  // Get selected categories
  const categories = Array.from(
    document.querySelectorAll('input[name="category"]:checked')
  ).map(cb => cb.value);

  if (categories.length === 0) {
    alert('Please select at least one category to scan.');
    return;
  }

  // Show progress section
  elements.progressSection.classList.remove('hidden');
  elements.progressSection.classList.add('scanning');
  elements.scanBtn.disabled = true;
  elements.browseBtn.disabled = true;


  try {
    const result = await window.api.startScan(selectedFolder);

    if (result.success) {
      scanResults = result.results;
      displayResults();
      switchToResults();
    } else {
      alert(`Scan failed: ${result.error}`);
    }
  } catch (error) {
    alert(`Scan error: ${error.message}`);
  } finally {
    elements.progressSection.classList.remove('scanning');
    elements.progressSection.classList.add('hidden');
    elements.scanBtn.disabled = false;
    elements.browseBtn.disabled = false;
  }
}

/**
 * Cancel ongoing scan
 */
async function cancelScan() {
  await window.api.cancelScan();
  elements.progressSection.classList.remove('scanning');
  elements.progressSection.classList.add('hidden');
  elements.scanBtn.disabled = false;
  elements.browseBtn.disabled = false;
}

/**
 * Setup progress listener (minimal - just for completion)
 */
function setupProgressListener() {
  window.api.onScanProgress((progress) => {
    // Animation handles visual feedback, no updates needed
  });
}

/**
 * Display scan results
 */
function displayResults() {
  if (!scanResults) return;

  const { summary, categories } = scanResults;

  // Update summary text
  elements.resultsSummary.innerHTML = `
    Scanned <strong>${summary.scannedFiles}</strong> files in <strong>${scanResults.scanTime}s</strong>
  `;

  // Create summary cards
  elements.summaryCards.innerHTML = `
    <div class="summary-card critical">
      <div class="summary-count">${summary.bySeverity.CRITICAL}</div>
      <div class="summary-label">Critical</div>
    </div>
    <div class="summary-card high">
      <div class="summary-count">${summary.bySeverity.HIGH}</div>
      <div class="summary-label">High</div>
    </div>
    <div class="summary-card medium">
      <div class="summary-count">${summary.bySeverity.MEDIUM}</div>
      <div class="summary-label">Medium</div>
    </div>
    <div class="summary-card low">
      <div class="summary-count">${summary.bySeverity.LOW}</div>
      <div class="summary-label">Low</div>
    </div>
  `;

  // Display issues by category
  if (summary.totalIssues === 0) {
    elements.issuesContainer.innerHTML = `
      <div class="no-results">
        <div class="no-results-icon">✅</div>
        <h3>No Security Issues Found</h3>
        <p>Your codebase passed all security checks. Great job!</p>
      </div>
    `;
    return;
  }

  let issuesHTML = '';

  for (const [key, category] of Object.entries(categories)) {
    if (category.issueCount === 0) continue;

    issuesHTML += `
      <div class="category-section" data-category="${key}">
        <div class="category-header">
          <span class="category-header-icon">${category.icon}</span>
          <span class="category-header-name">${category.name}</span>
          <span class="category-header-count">${category.issueCount} issues</span>
        </div>
        <div class="category-issues">
          ${category.issues.map((issue, index) => createIssueCard(issue, key, index)).join('')}
        </div>
      </div>
    `;
  }

  elements.issuesContainer.innerHTML = issuesHTML;

  // Add click handlers to issue cards
  document.querySelectorAll('.issue-card').forEach(card => {
    card.addEventListener('click', () => {
      const categoryKey = card.dataset.category;
      const issueIndex = parseInt(card.dataset.index);
      const issue = scanResults.categories[categoryKey].issues[issueIndex];
      showIssueDetail(issue);
    });
  });
}

/**
 * Create HTML for an issue card
 */
function createIssueCard(issue, categoryKey, index) {
  return `
    <div class="issue-card" data-category="${categoryKey}" data-index="${index}" data-severity="${issue.severity}">
      <span class="issue-severity ${issue.severity.toLowerCase()}">${issue.severity}</span>
      <div class="issue-content">
        <div class="issue-title">${issue.name}</div>
        <div class="issue-file">${issue.file}:${issue.line}</div>
        <div class="issue-description">${issue.description}</div>
      </div>
      <span class="issue-arrow">›</span>
    </div>
  `;
}

/**
 * Setup severity and category filters
 */
function setupFilters() {
  // Severity filters
  elements.severityFilterBtns.forEach(btn => {
    btn.addEventListener('click', () => {
      elements.severityFilterBtns.forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      currentSeverityFilter = btn.dataset.severity;
      applyFilters();
    });
  });

  // Category filters
  elements.categoryFilterBtns.forEach(btn => {
    btn.addEventListener('click', () => {
      elements.categoryFilterBtns.forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      currentCategoryFilter = btn.dataset.category;
      applyFilters();
    });
  });
}

/**
 * Apply both severity and category filters
 */
function applyFilters() {
  document.querySelectorAll('.issue-card').forEach(card => {
    const matchesSeverity = currentSeverityFilter === 'all' || card.dataset.severity === currentSeverityFilter;
    const matchesCategory = currentCategoryFilter === 'all' || card.dataset.category === currentCategoryFilter;

    if (matchesSeverity && matchesCategory) {
      card.classList.remove('hidden');
    } else {
      card.classList.add('hidden');
    }
  });

  // Hide empty category sections
  document.querySelectorAll('.category-section').forEach(section => {
    const visibleIssues = section.querySelectorAll('.issue-card:not(.hidden)');
    section.style.display = visibleIssues.length > 0 ? 'block' : 'none';
  });

  // Update visible count
  updateVisibleCount();
}

/**
 * Update the count of visible issues
 */
function updateVisibleCount() {
  const total = document.querySelectorAll('.issue-card').length;
  const visible = document.querySelectorAll('.issue-card:not(.hidden)').length;

  if (total > 0 && visible < total) {
    elements.resultsSummary.innerHTML = `Showing <strong>${visible}</strong> of <strong>${total}</strong> issues`;
  }
}

/**
 * Setup modal functionality
 */
function setupModal() {
  elements.modalClose.addEventListener('click', closeModal);
  elements.modalBackdrop.addEventListener('click', closeModal);

  // Close on escape key
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') closeModal();
  });
}

/**
 * Show issue detail in modal
 */
function showIssueDetail(issue) {
  elements.modalTitle.textContent = issue.name;

  elements.modalBody.innerHTML = `
    <div class="modal-section">
      <div class="modal-section-title">Severity</div>
      <div class="modal-section-content">
        <span class="issue-severity ${issue.severity.toLowerCase()}">${issue.severity}</span>
      </div>
    </div>

    <div class="modal-section">
      <div class="modal-section-title">Location</div>
      <div class="modal-section-content">
        <code class="modal-code">${issue.file}:${issue.line}:${issue.column}</code>
      </div>
    </div>

    <div class="modal-section">
      <div class="modal-section-title">Code</div>
      <div class="modal-section-content">
        <pre class="modal-code">${escapeHtml(issue.code)}</pre>
      </div>
    </div>

    <div class="modal-section">
      <div class="modal-section-title">Description</div>
      <div class="modal-section-content">
        ${issue.description}
      </div>
    </div>

    <div class="modal-section">
      <div class="modal-section-title">Recommendation</div>
      <div class="modal-section-content modal-recommendation">
        ${issue.recommendation}
      </div>
    </div>
  `;

  elements.modal.classList.remove('hidden');
}

/**
 * Close the modal
 */
function closeModal() {
  elements.modal.classList.add('hidden');
}

/**
 * Switch to results view
 */
function switchToResults() {
  elements.navItems.forEach(nav => nav.classList.remove('active'));
  document.querySelector('[data-view="results"]').classList.add('active');

  elements.views.forEach(v => v.classList.remove('active'));
  document.getElementById('results-view').classList.add('active');
}

/**
 * Escape HTML entities
 */
function escapeHtml(text) {
  const div = document.createElement('div');
  div.textContent = text;
  return div.innerHTML;
}
