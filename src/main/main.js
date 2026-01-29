/**
 * AmISafe - Main Electron Process
 *
 * This is the main process that creates the browser window
 * and handles IPC communication with the renderer process.
 */

const { app, BrowserWindow, ipcMain, dialog } = require('electron');
const path = require('path');
const { SecurityScanner } = require('../scanner/scanner');

let mainWindow;
let scanner;

/**
 * Create the main application window
 */
function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1400,
    height: 900,
    minWidth: 1000,
    minHeight: 700,
    backgroundColor: '#0a0a1a',
    titleBarStyle: 'hiddenInset',
    title: 'DeepGuard',
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
      preload: path.join(__dirname, 'preload.js')
    }
  });

  mainWindow.loadFile(path.join(__dirname, '../renderer/index.html'));

  // Open DevTools in development
  if (process.env.NODE_ENV === 'development') {
    mainWindow.webContents.openDevTools();
  }

  mainWindow.on('closed', () => {
    mainWindow = null;
  });
}

// App lifecycle
app.whenReady().then(() => {
  createWindow();
  scanner = new SecurityScanner();

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      createWindow();
    }
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit();
  }
});

// IPC Handlers

/**
 * Handle folder selection dialog
 */
ipcMain.handle('select-folder', async () => {
  const result = await dialog.showOpenDialog(mainWindow, {
    properties: ['openDirectory'],
    title: 'Select folder to scan'
  });

  if (result.canceled) {
    return null;
  }

  return result.filePaths[0];
});

/**
 * Handle security scan request
 */
ipcMain.handle('start-scan', async (event, folderPath) => {
  try {
    // Send progress updates to renderer
    const progressCallback = (progress) => {
      mainWindow.webContents.send('scan-progress', progress);
    };

    const results = await scanner.scan(folderPath, progressCallback);
    return { success: true, results };
  } catch (error) {
    return { success: false, error: error.message };
  }
});

/**
 * Handle scan cancellation
 */
ipcMain.handle('cancel-scan', async () => {
  if (scanner) {
    scanner.cancel();
  }
  return { success: true };
});
