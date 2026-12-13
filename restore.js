// Runs once before the server opens the database. If the disk is empty (free hosting wipes it) it brings your data back from the encrypted backup.
const fs = require('fs'), path = require('path'), RB = require('./remote-backup');
const DB = path.resolve(process.env.DB_PATH || 'wallet.db');
(async () => {
  if (!RB.enabled()) { console.log('[restore] cloud backup not set up (see BACKUP_GH_* settings)'); return; }
  if (fs.existsSync(DB) && fs.statSync(DB).size > 0) { console.log('[restore] database is already on the disk: keeping it'); return; }
  const buf = await RB.download();
  if (!buf) { console.log('[restore] no backup saved yet: starting empty'); return; }
  const snap = JSON.parse(RB.decrypt(buf).toString());
  fs.mkdirSync(path.dirname(DB), { recursive: true });
  for (const [name, b64] of Object.entries(snap.files)) fs.writeFileSync(name === 'wallet.db' ? DB : path.join(path.dirname(DB), path.basename(name)), Buffer.from(b64, 'base64'));
  console.log('[restore] data restored from the backup made at ' + new Date(snap.at).toISOString() + ': ' + Object.keys(snap.files).join(', '));
})().catch((e) => { console.error('[restore] FAILED: ' + e.message); process.exit(2); });
