// Trade coin site settings API. In server.js add, after `app` is created and express.json() is set up:
//   require('./site-config')(app);
// Stores the settings in site.json next to the database file. Only admin tokens can change them.
const fs = require('fs'), path = require('path'), jwt = require('jsonwebtoken');
const FILE = path.join(path.dirname(process.env.DB_PATH || path.join(__dirname, 'wallet.db')), 'site.json');
module.exports = (app, guard) => { // guard = [auth, adminOnly] from server.js
  const read = () => { try { return JSON.parse(fs.readFileSync(FILE, 'utf8')); } catch (e) { return { layout: 1 }; } };
  app.get('/site/config', (req, res) => { res.set('Cache-Control', 'no-store'); res.json(read()); });
  const save = (req, res) => {
    if (!guard) { // legacy fallback (no guard given): look at the token itself
      try { const p = jwt.verify((req.headers.authorization || '').replace(/^Bearer /, ''), process.env.JWT_SECRET); if (p.role !== 'admin') return res.status(403).json({ error: 'Admin only' }); }
      catch (e) { return res.status(401).json({ error: 'Please log in again' }); }
    }
    const num = (v, lo, hi, d) => { v = Number(v); return Number.isFinite(v) ? Math.min(hi, Math.max(lo, v)) : d; }, colr = (v, d) => (/^#[0-9a-f]{6}$/i.test(v) || v === 'transparent') ? v : d;
    const b = req.body || {}, l = parseInt(b.layout, 10), vars = {};
    for (const k in (b.vars || {})) if (/^[a-z-]{1,20}$/.test(k) && /^#[0-9a-f]{6}$/i.test(b.vars[k])) vars[k] = b.vars[k];
    const c = { layout: l >= 1 && l <= 10 ? l : 1, title: String(b.title || '').slice(0, 80), vars, css: String(b.css || '').slice(0, 20000),
      texts: (Array.isArray(b.texts) ? b.texts : []).slice(0, 120).map((r) => ({ sel: String(r.sel || '').slice(0, 120), text: String(r.text || '').slice(0, 500) })),
      styles: (Array.isArray(b.styles) ? b.styles : []).slice(0, 120).map((r) => ({ sel: String(r.sel || '').replace(/[{}<>\\]/g, '').slice(0, 160), css: String(r.css || '').replace(/[{}<>\\]|url\s*\(|expression|@import/gi, '').slice(0, 300) })).filter((r) => r.sel),
      blocks: (Array.isArray(b.blocks) ? b.blocks : []).slice(0, 60).map((k) => ({ id: num(k.id, 0, 1e9, 0), t: ['text', 'btn', 'box', 'circle', 'line', 'img', 'tri', 'star', 'heart', 'arrow', 'hex', 'diamond', 'emoji'].includes(k.t) ? k.t : 'text', x: num(k.x, -400, 800, 0), y: num(k.y, 0, 3000, 0), w: num(k.w, 8, 800, 100), h: num(k.h, 8, 1200, 40), txt: String(k.txt || '').slice(0, 120), fill: colr(k.fill, 'transparent'), col: colr(k.col, '#ffffff'), fs: num(k.fs, 8, 80, 16), r: num(k.r, 0, 80, 0), o: num(k.o, 0.05, 1, 1), fw: num(k.fw, 300, 900, 600), al: ['left', 'center', 'right'].includes(k.al) ? k.al : 'center', rot: num(k.rot, -180, 180, 0), z: num(k.z, 0, 999, 1), bw: num(k.bw, 0, 20, 0), bc: colr(k.bc, '#ffffff'), link: /^(https:\/\/|\/|#)[^\s"'<>]{0,300}$/.test(k.link || '') ? String(k.link) : '', src: /^(https:\/\/|\/)[^\s"'<>]{1,400}$/.test(k.src || '') ? String(k.src) : '', hide: !!k.hide,
        ff: String(k.ff || '').replace(/[^\w ,'"-]/g, '').slice(0, 80), it: !!k.it, ul: !!k.ul, up: !!k.up, ls: num(k.ls, -5, 30, 0), sh: ['none', 'soft', 'hard', 'glow'].includes(k.sh) ? k.sh : 'none', bl: num(k.bl, 0, 30, 0),
        g1: colr(k.g1, ''), g2: colr(k.g2, ''), ga: num(k.ga, 0, 360, 135), an: ['none', 'fade', 'pulse', 'float', 'spin', 'slide'].includes(k.an) ? k.an : 'none', fx: !!k.fx, lk: !!k.lk })),
      font: String(b.font || '').replace(/[^\w ,'"-]/g, '').slice(0, 80), fsb: num(b.fsb, 0, 22, 0),
      hideTabs: (Array.isArray(b.hideTabs) ? b.hideTabs : []).slice(0, 10).map((x) => String(x).slice(0, 20)) };
    c.rev = Date.now(); // lets every open page notice the new version
    fs.writeFileSync(FILE, JSON.stringify(c)); res.json(c);
  };
  app.put('/admin/site', ...(guard || []), save);
  app.post('/admin/site', ...(guard || []), save);
};
