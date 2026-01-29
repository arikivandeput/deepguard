/**
 * AmISafe - Preload Script
 *
 * Securely exposes IPC methods to the renderer process
 * using contextBridge for security.
 */

const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('api', {
  /**
   * Open folder selection dialog
   * @returns {Promise<string|null>} Selected folder path or null if cancelled
   */
  selectFolder: () => ipcRenderer.invoke('select-folder'),

  /**
   * Start security scan on the specified folder
   * @param {string} folderPath - Path to the folder to scan
   * @returns {Promise<Object>} Scan results
   */
  startScan: (folderPath) => ipcRenderer.invoke('start-scan', folderPath),

  /**
   * Cancel the current scan
   * @returns {Promise<Object>} Cancellation result
   */
  cancelScan: () => ipcRenderer.invoke('cancel-scan'),

  /**
   * Listen for scan progress updates
   * @param {Function} callback - Callback function for progress updates
   */
  onScanProgress: (callback) => {
    ipcRenderer.on('scan-progress', (event, progress) => callback(progress));
  },

  /**
   * Remove scan progress listener
   */
  removeScanProgressListener: () => {
    ipcRenderer.removeAllListeners('scan-progress');
  }
});
