const { ipcRenderer } = require('electron');
ipcRenderer.invoke('fixture:greet');
ipcRenderer.send('fixture:ping');
