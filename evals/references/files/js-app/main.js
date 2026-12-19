const { ipcMain } = require('electron');
const { greet } = require('./lib/util.js');
ipcMain.handle('fixture:greet', () => {});
ipcMain.on('fixture:ping', () => {});
