import path from 'node:path';
import { ExposureStore } from './store.js';
import { createAppServer } from './server.js';

const PORT = Number(process.env.PORT || 8080);
const HOST = process.env.HOST || '0.0.0.0';
const DATA_DIR = process.env.DATA_DIR || '/app/data';
const DB_PATH = path.join(DATA_DIR, 'exposure.db');

const store = new ExposureStore(DB_PATH);
const server = createAppServer(store);

server.listen(PORT, HOST, () => {
  console.log(`Exposure Stage 2 server listening on http://${HOST}:${PORT} (db=${DB_PATH})`);
});

let shuttingDown = false;
function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`Received ${signal}, shutting down cleanly...`);
  server.close(() => {
    try {
      store.close();
    } catch (err) {
      console.error('Error closing SQLite database:', err);
    }
    process.exit(0);
  });
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
