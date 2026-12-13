// Free-hosting safety net: keeps an ENCRYPTED copy of your data in a PRIVATE GitHub repository (as a release file, so the repo never grows),
// and restores it automatically when the free server's temporary disk has been wiped. No disk needed.
const crypto = require('crypto');
const E = process.env;
const H = { Authorization: 'Bearer ' + E.BACKUP_GH_TOKEN, 'User-Agent': 'tradecoin-backup', 'X-GitHub-Api-Version': '2022-11-28' };
const enabled = () => !!(E.BACKUP_GH_TOKEN && E.BACKUP_GH_REPO && E.BACKUP_KEY && typeof fetch === 'function');
function encrypt(buf) {
  const salt = crypto.randomBytes(16), iv = crypto.randomBytes(12), key = crypto.scryptSync(E.BACKUP_KEY, salt, 32), c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(buf), c.final()]); return Buffer.concat([Buffer.from('TCB1'), salt, iv, c.getAuthTag(), ct]);
}
function decrypt(b) {
  if (b.subarray(0, 4).toString() !== 'TCB1') throw new Error('not a Trade coin backup');
  const key = crypto.scryptSync(E.BACKUP_KEY, b.subarray(4, 20), 32), d = crypto.createDecipheriv('aes-256-gcm', key, b.subarray(20, 32));
  d.setAuthTag(b.subarray(32, 48)); return Buffer.concat([d.update(b.subarray(48)), d.final()]);
}
const gh = (p, o = {}) => fetch('https://api.github.com/repos/' + E.BACKUP_GH_REPO + p, { ...o, headers: { ...H, Accept: 'application/vnd.github+json', ...(o.headers || {}) } });
async function release(create) {
  let r = await gh('/releases/tags/tc-backup');
  if (r.status === 404) { if (!create) return null; r = await gh('/releases', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ tag_name: 'tc-backup', name: 'Encrypted database backups', body: 'Do not delete.', prerelease: true }) }); }
  if (!r.ok) throw new Error('GitHub ' + r.status + ' ' + (await r.text()).slice(0, 120));
  return r.json();
}
const newest = (rel) => rel.assets.filter((a) => a.name.endsWith('.enc')).sort((x, y) => y.name.localeCompare(x.name));
async function download() {
  const rel = await release(false); if (!rel) return null; const a = newest(rel)[0]; if (!a) return null;
  const r = await fetch(a.url, { headers: { ...H, Accept: 'application/octet-stream' } }); if (!r.ok) throw new Error('GitHub ' + r.status);
  return Buffer.from(await r.arrayBuffer());
}
async function upload(buf) {
  const rel = await release(true), name = 'wallet-' + String(Date.now()).padStart(15, '0') + '.enc';
  const r = await fetch('https://uploads.github.com/repos/' + E.BACKUP_GH_REPO + '/releases/' + rel.id + '/assets?name=' + name, { method: 'POST', headers: { ...H, Accept: 'application/vnd.github+json', 'Content-Type': 'application/octet-stream' }, body: buf });
  if (!r.ok) throw new Error('GitHub ' + r.status + ' ' + (await r.text()).slice(0, 120));
  for (const a of newest(rel).slice(1)) await gh('/releases/assets/' + a.id, { method: 'DELETE' }); // keep the new one and the one before it
}
module.exports = { enabled, encrypt, decrypt, download, upload };
