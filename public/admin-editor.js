/* Trade coin visual editor (Admin > Editor). Canva-style: drag, resize, add shapes/text/buttons/images, pick any element on the page, undo/redo, layers. */
async function editor() {
  if (window.__edKey) document.removeEventListener('keydown', window.__edKey);
  const C = await fetch('/site/config', { cache: 'no-store' }).then((r) => r.json()).catch(() => ({}));
  const norm = (c) => Object.assign({ layout: 1, title: '', vars: {}, css: '', texts: [], styles: [], blocks: [], hideTabs: [] }, c || {});
  let cfg = norm(C), sel = null, picked = null, tab = 'design', undo = [], redo = [], snap = true, picking = false, W = 390, lastKey = '', lastT = 0, fw, fd, hov;
  let nextId = Math.max(0, ...cfg.blocks.map((b) => b.id || 0)) + 1;
  const LAY = ['Classic', 'Wide pro', 'Compact', 'Centered app', 'Sidebar', 'Gold luxe', 'Neon', 'Light clean', 'Rounded cards', 'Terminal'];
  const BASE = { x: 60, y: 80, o: 1, fw: 600, al: 'center', rot: 0, z: 1, bw: 0, bc: '#ffffff', link: '', src: '', hide: false, fill: 'transparent', col: '#ffffff', fs: 16, r: 0, txt: '' };
  const DEF = { text: { t: 'text', w: 200, h: 40, txt: 'Your text', fs: 22 }, btn: { t: 'btn', w: 160, h: 44, txt: 'Button', fill: '#2b6aee', r: 10 }, box: { t: 'box', w: 200, h: 120, fill: '#2b6aee', r: 12 },
    circle: { t: 'circle', w: 100, h: 100, fill: '#a855f7' }, line: { t: 'line', w: 200, h: 4, fill: '#ffffff', r: 2 }, img: { t: 'img', w: 200, h: 140, r: 10 } };
  const cur = () => cfg.blocks.find((b) => b.id === sel);
  const sn = (v) => Math.round(snap ? Math.round(v / 5) * 5 : v);
  const hex = (c) => { const m = String(c).match(/\d+(\.\d+)?/g); if (!m || m.length < 3) return '#000000'; return '#' + m.slice(0, 3).map((x) => Math.round(+x).toString(16).padStart(2, '0')).join(''); };
  const push = (key) => { const now = Date.now(); if (key && key === lastKey && now - lastT < 800) { lastT = now; return; } lastKey = key || ''; lastT = now; undo.push(JSON.stringify(cfg)); if (undo.length > 80) undo.shift(); redo = []; };
  const restore = (s) => { cfg = norm(JSON.parse(s)); if (!cur()) sel = null; applyAll(); };
  const doUndo = () => { if (!undo.length) return; redo.push(JSON.stringify(cfg)); restore(undo.pop()); };
  const doRedo = () => { if (!redo.length) return; undo.push(JSON.stringify(cfg)); restore(redo.pop()); };

  $('#view').innerHTML = `<div class="ed">
    <div class="edbar">
      <button data-a="undo">↶ Undo</button><button data-a="redo">↷ Redo</button>
      <button data-add="text">+ Text</button><button data-add="btn">+ Button</button><button data-add="box">+ Box</button><button data-add="circle">+ Circle</button><button data-add="line">+ Line</button><button data-add="img">+ Image</button>
      <button data-a="pick" id="edpick">⌖ Pick page element</button><button data-a="snap" id="edsnap" class="on">Snap</button>
      <select id="edw"><option value="390">Phone</option><option value="768">Tablet</option><option value="1100">Desktop</option></select>
      <button class="go" data-a="save">Publish</button></div>
    <div class="edmain"><div class="edstage"><div class="edframe" id="edframe" style="width:390px"><iframe id="edf" title="Page preview" src="/?edit=1"></iframe></div></div>
      <div class="edside"><div class="edtabs"><button data-tab="design" class="on">Design</button><button data-tab="page">Page</button><button data-tab="layers">Layers</button></div><div id="edpanel"></div></div></div></div>`;
  const F = $('#edf');
  function applyAll() { if (!fw || !fw.tcSite) return; fw.tcSite.apply(cfg); drawSel(); panel(); }
  function redraw() { if (!fw || !fw.tcSite) return; fw.tcSite.render(cfg.blocks); drawSel(); panel(); }

  F.addEventListener('load', () => {
    fw = F.contentWindow; fd = fw.document;
    const st = fd.createElement('style'); st.textContent = '.tcb{touch-action:none;cursor:move;user-select:none;-webkit-user-select:none}body{-webkit-touch-callout:none}';
    fd.head.appendChild(st); applyAll();
    fd.addEventListener('pointerdown', (e) => {
      if (picking) { e.preventDefault(); e.stopPropagation(); pickEl(e.target); return; }
      const h = e.target.closest && e.target.closest('[data-h]'), bEl = e.target.closest && e.target.closest('.tcb');
      if (h && cur()) { drag(e, 'resize', h.dataset.h); return; }
      if (bEl) { sel = +bEl.dataset.id; picked = null; tab = 'design'; drawSel(); panel(); drag(e, 'move'); e.preventDefault(); return; }
      if (sel !== null) { sel = null; drawSel(); panel(); }
    }, true);
    fd.addEventListener('click', (e) => { if (picking) { e.preventDefault(); e.stopPropagation(); } }, true);
    fd.addEventListener('pointerover', (e) => { if (!picking) return; if (hov) hov.style.outline = ''; hov = e.target; if (hov.style) hov.style.outline = '2px solid #8b5cf6'; }, true);
    fd.addEventListener('keydown', window.__edKey);
  });

  function drawSel() {
    if (!fd) return; let s = fd.getElementById('tcSel'); const b = cur(), stg = fd.getElementById('tcStage');
    if (!b || !stg) { if (s) s.remove(); return; }
    if (!s) {
      s = fd.createElement('div'); s.id = 'tcSel'; s.style.cssText = 'position:absolute;pointer-events:none;border:2px solid #8b5cf6;box-sizing:border-box;z-index:1000';
      ['nw', 'ne', 'sw', 'se'].forEach((k) => { const d = fd.createElement('i'); d.setAttribute('data-h', k);
        d.style.cssText = 'position:absolute;width:16px;height:16px;background:#fff;border:2px solid #8b5cf6;border-radius:50%;pointer-events:auto;touch-action:none;' + (k[0] === 'n' ? 'top:-9px;' : 'bottom:-9px;') + (k[1] === 'w' ? 'left:-9px;' : 'right:-9px;') + 'cursor:' + (k === 'nw' || k === 'se' ? 'nwse' : 'nesw') + '-resize';
        s.appendChild(d); });
      stg.appendChild(s);
    }
    Object.assign(s.style, { left: b.x + 'px', top: b.y + 'px', width: b.w + 'px', height: b.h + 'px', transform: b.rot ? 'rotate(' + b.rot + 'deg)' : '' });
  }
  function place(b) {
    const el = fd.querySelector('.tcb[data-id="' + b.id + '"]'); if (el) Object.assign(el.style, { left: b.x + 'px', top: b.y + 'px', width: b.w + 'px', height: b.h + 'px' });
    drawSel(); ['x', 'y', 'w', 'h'].forEach((k) => { const i = $('#edpanel [data-f="' + k + '"]'); if (i) i.value = b[k]; });
  }
  function drag(e, mode, hd) {
    const b = cur(); if (!b) return; const sx = e.clientX, sy = e.clientY, o = { x: b.x, y: b.y, w: b.w, h: b.h }, before = JSON.stringify(cfg); let moved = false;
    const mv = (ev) => {
      const dx = ev.clientX - sx, dy = ev.clientY - sy; if (!moved && Math.abs(dx) + Math.abs(dy) < 3) return; moved = true;
      if (mode === 'move') { b.x = sn(o.x + dx); b.y = Math.max(0, sn(o.y + dy)); if (snap && Math.abs(b.x + b.w / 2 - 260) < 7) b.x = Math.round(260 - b.w / 2); }
      else { let x = o.x, y = o.y, w = o.w, h = o.h;
        if (hd.includes('e')) w = o.w + dx; if (hd.includes('s')) h = o.h + dy; if (hd.includes('w')) { w = o.w - dx; x = o.x + dx; } if (hd.includes('n')) { h = o.h - dy; y = o.y + dy; }
        if (w < 8) { if (hd.includes('w')) x -= 8 - w; w = 8; } if (h < 8) { if (hd.includes('n')) y -= 8 - h; h = 8; }
        b.x = sn(x); b.y = Math.max(0, sn(y)); b.w = sn(w); b.h = sn(h); }
      place(b); };
    const up = () => { fd.removeEventListener('pointermove', mv); fd.removeEventListener('pointerup', up); fd.removeEventListener('pointercancel', up); if (moved) { undo.push(before); redo = []; lastKey = ''; } };
    fd.addEventListener('pointermove', mv); fd.addEventListener('pointerup', up); fd.addEventListener('pointercancel', up);
  }
  function addBlock(t) {
    push(); const sc = fw ? fw.scrollY : 0, b = Object.assign({}, BASE, DEF[t], { id: nextId++, y: Math.round(sc + 100), z: cfg.blocks.length + 1 });
    b.x = Math.round(260 - b.w / 2); cfg.blocks.push(b); sel = b.id; picked = null; tab = 'design'; redraw();
  }
  function remove() { const b = cur(); if (!b) return; push(); cfg.blocks = cfg.blocks.filter((x) => x !== b); sel = null; redraw(); }
  function dup() { const b = cur(); if (!b) return; push(); const c = Object.assign({}, b, { id: nextId++, x: b.x + 15, y: b.y + 15, z: cfg.blocks.length + 1 }); cfg.blocks.push(c); sel = c.id; redraw(); }
  function order(id, dir) {
    const arr = cfg.blocks.slice().sort((a, b) => a.z - b.z), i = arr.findIndex((b) => b.id === id), j = i + dir; if (j < 0 || j >= arr.length) return;
    push(); [arr[i], arr[j]] = [arr[j], arr[i]]; arr.forEach((b, k) => { b.z = k + 1; }); redraw();
  }

  /* ---- page elements: pick anything on the page, change its text / colours / size / visibility ---- */
  function selOf(el) {
    const esc = fw.CSS && fw.CSS.escape ? fw.CSS.escape : (x) => x, parts = []; let n = el;
    while (n && n.nodeType === 1 && n !== fd.body && n !== fd.documentElement && parts.length < 4) {
      if (n.id) { parts.unshift('#' + esc(n.id)); break; }
      let p = n.tagName.toLowerCase(); const cls = [...n.classList].filter((c) => /^[\w-]+$/.test(c) && !/^(on|active|open|show|hide|sel)/.test(c)).slice(0, 2);
      if (cls.length) p += '.' + cls.map(esc).join('.'); else { const sib = [...n.parentNode.children].filter((x) => x.tagName === n.tagName); if (sib.length > 1) p += ':nth-of-type(' + (sib.indexOf(n) + 1) + ')'; }
      parts.unshift(p); n = n.parentNode;
    }
    return parts.join(' > ');
  }
  function pickEl(t) {
    if (hov) hov.style.outline = ''; picking = false; $('#edpick').classList.remove('on');
    if (!t || t.closest('.tcb,#tcSel') || t === fd.body || t === fd.documentElement) { say('Pick an element of the page itself.'); return; }
    sel = null; drawSel(); picked = { sel: selOf(t), leaf: !t.children.length, cs: fw.getComputedStyle(t), n: fd.querySelectorAll(selOf(t)).length }; tab = 'design'; panel();
  }
  const entry = (sel, make) => { let e = cfg.styles.find((r) => r.sel === sel); if (!e && make) { e = { sel, css: '' }; cfg.styles.push(e); } return e; };
  const parse = (css) => { const m = {}; String(css || '').split(';').forEach((d) => { const i = d.indexOf(':'); if (i > 0) m[d.slice(0, i).trim()] = d.slice(i + 1).trim(); }); return m; };
  function setProp(sel, prop, val) {
    const e = entry(sel, true), m = parse(e.css); if (val === '' || val == null) delete m[prop]; else m[prop] = val;
    e.css = Object.keys(m).map((k) => k + ':' + m[k]).join(';'); if (!e.css) cfg.styles = cfg.styles.filter((r) => r !== e);
  }
  function setText(sel, text) { let e = cfg.texts.find((r) => r.sel === sel); if (!e) { e = { sel, text }; cfg.texts.push(e); } e.text = text; }

  /* ---- side panel ---- */
  const fld = (label, f, v, type = 'number', extra = '') => `<label class="edl">${label}<input data-f="${f}" type="${type}" value="${esc(v)}" ${extra}></label>`;
  const colr = (label, f, v) => `<label class="edl">${label}<input data-f="${f}" type="color" value="${/^#[0-9a-f]{6}$/i.test(v) ? v : '#000000'}" style="height:40px;padding:2px"></label>`;
  function panel() {
    const P = $('#edpanel'); if (!P) return; document.querySelectorAll('.edtabs button').forEach((b) => b.classList.toggle('on', b.dataset.tab === tab));
    if (tab === 'page') { P.innerHTML = pagePanel(); return; }
    if (tab === 'layers') { P.innerHTML = layersPanel(); return; }
    const b = cur();
    if (b) {
      P.innerHTML = `<div class="mute">${esc(b.t)} selected. Drag it on the page, pull a corner to resize.</div>
      ${b.t === 'text' || b.t === 'btn' ? fld('Text', 'txt', b.txt, 'text', 'maxlength="120"') : ''}${b.t === 'btn' ? fld('Link (https:// or /page)', 'link', b.link, 'text') : ''}${b.t === 'img' ? fld('Image address (https://…)', 'src', b.src, 'text') : ''}
      <div class="edg">${fld('Size', 'fs', b.fs)}<label class="edl">Weight<select data-f="fw">${[400, 600, 800].map((w) => `<option ${b.fw == w ? 'selected' : ''}>${w}</option>`).join('')}</select></label>
      <label class="edl">Align<select data-f="al">${['left', 'center', 'right'].map((w) => `<option ${b.al === w ? 'selected' : ''}>${w}</option>`).join('')}</select></label></div>
      <div class="edg">${colr('Text', 'col', b.col)}${colr('Fill', 'fill', b.fill)}${colr('Border', 'bc', b.bc)}</div>
      <div class="edg">${fld('Radius', 'r', b.r)}${fld('Border', 'bw', b.bw)}${fld('Rotate', 'rot', b.rot)}</div>
      <label class="edl">Opacity<input data-f="o" type="range" min="0.05" max="1" step="0.05" value="${b.o}"></label>
      <div class="edg">${fld('X', 'x', b.x)}${fld('Y', 'y', b.y)}${fld('W', 'w', b.w)}${fld('H', 'h', b.h)}</div>
      <div class="row"><button data-a="fillnone">No fill</button><button data-a="front">Front</button><button data-a="back">Back</button></div>
      <div class="row" style="margin-top:6px"><button data-a="dup">Duplicate</button><button class="bad" data-a="del">Delete</button></div>`;
    } else if (picked) {
      const m = parse((entry(picked.sel) || {}).css), tx = cfg.texts.find((r) => r.sel === picked.sel), cs = picked.cs;
      P.innerHTML = `<div class="mute">Page element <code>${esc(picked.sel)}</code> (${picked.n} on the page)</div>
      ${picked.leaf ? `<label class="edl">Text<input data-e="text" type="text" value="${esc(tx ? tx.text : '')}" placeholder="New text"></label>` : '<div class="mute">This element holds other elements: change its look below.</div>'}
      <div class="edg"><label class="edl">Text colour<input data-e="color" type="color" value="${hex(m.color || cs.color)}" style="height:40px;padding:2px"></label>
      <label class="edl">Background<input data-e="background" type="color" value="${hex(m.background || cs.backgroundColor)}" style="height:40px;padding:2px"></label></div>
      <div class="edg"><label class="edl">Size px<input data-e="font-size" type="number" value="${parseInt(m['font-size'] || cs.fontSize)}"></label>
      <label class="edl">Radius px<input data-e="border-radius" type="number" value="${parseInt(m['border-radius'] || cs.borderRadius) || 0}"></label>
      <label class="edl">Opacity<input data-e="opacity" type="number" step="0.1" min="0" max="1" value="${m.opacity || cs.opacity}"></label></div>
      <label class="edl"><span><input data-e="hide" type="checkbox" style="width:auto" ${m.display === 'none' ? 'checked' : ''}> Hide this element</span></label>
      <button data-a="resetel" style="width:100%">Reset this element</button>`;
    } else P.innerHTML = '<div class="mute">Tap a shape on the page to select it, add one with the buttons above, or press “Pick page element” and tap any part of your page to restyle it.</div>';
  }
  function pagePanel() {
    const v = cfg.vars || {}, c = (k, d) => `<label class="edl">${k}<input data-v="${k}" type="color" value="${esc(v[k] || d)}" style="height:40px;padding:2px"></label>`;
    return `<b>Layout</b><div class="row" id="edlay" style="margin:6px 0">${LAY.map((n, i) => `<button data-l="${i + 1}" class="${(cfg.layout || 1) === i + 1 ? 'on' : ''}" style="flex:1 1 44%">${i + 1}. ${n}</button>`).join('')}</div>
    <label class="edl">Page title<input data-p="title" type="text" value="${esc(cfg.title)}" placeholder="Trade coin"></label>
    <b>Colours</b><div class="edg">${c('accent', '#2b6aee')}${c('buy', '#2b6aee')}${c('sell', '#ea3b44')}${c('bg', '#18171a')}</div>
    <b>Hide sections</b><div class="row">${['quotes', 'charts', 'strategies', 'glossary'].map((n) => `<label style="flex:1 1 40%"><input type="checkbox" data-hide="${n}" style="width:auto" ${(cfg.hideTabs || []).includes(n) ? 'checked' : ''}> ${n}</label>`).join('')}</div>`;
  }
  function layersPanel() {
    const arr = cfg.blocks.slice().sort((a, b) => b.z - a.z); if (!arr.length) return '<div class="mute">No shapes yet. Add one with the buttons above.</div>';
    return arr.map((b) => `<div class="acc2 ${b.id === sel ? 'on' : ''}" data-sel="${b.id}"><span>${esc(b.t)} · ${esc((b.txt || '').slice(0, 18))}</span><span><button data-o="${b.id}" data-d="1">↑</button><button data-o="${b.id}" data-d="-1">↓</button><button data-hid="${b.id}">${b.hide ? 'Show' : 'Hide'}</button></span></div>`).join('');
  }

  /* ---- events ---- */
  const root = $('#view .ed');
  root.addEventListener('click', async (e) => {
    const t = e.target.closest('button'); if (!t) return;
    if (t.dataset.add) return addBlock(t.dataset.add);
    if (t.dataset.tab) { tab = t.dataset.tab; return panel(); }
    if (t.dataset.l) { push(); cfg.layout = +t.dataset.l; applyAll(); return; }
    if (t.dataset.o) { return order(+t.dataset.o, +t.dataset.d); }
    if (t.dataset.hid) { const b = cfg.blocks.find((x) => x.id === +t.dataset.hid); push(); b.hide = !b.hide; return redraw(); }
    const a = t.dataset.a; if (!a) return;
    if (a === 'undo') doUndo(); else if (a === 'redo') doRedo(); else if (a === 'del') remove(); else if (a === 'dup') dup();
    else if (a === 'front') { const b = cur(); if (b) { push(); b.z = Math.max(1, ...cfg.blocks.map((x) => x.z)) + 1; redraw(); } }
    else if (a === 'back') { const b = cur(); if (b) { push(); b.z = 0; redraw(); } }
    else if (a === 'fillnone') { const b = cur(); if (b) { push(); b.fill = 'transparent'; redraw(); } }
    else if (a === 'snap') { snap = !snap; t.classList.toggle('on', snap); }
    else if (a === 'pick') { picking = !picking; t.classList.toggle('on', picking); if (!picking && hov) hov.style.outline = ''; if (picking) say('Tap the part of the page you want to change.', true); }
    else if (a === 'resetel' && picked) { push(); cfg.styles = cfg.styles.filter((r) => r.sel !== picked.sel); cfg.texts = cfg.texts.filter((r) => r.sel !== picked.sel); say('Reset. Publish and reload the page to see the original.', true); applyAll(); }
    else if (a === 'save') {
      try { const r = await api('/admin/site', { method: 'POST', body: JSON.stringify(cfg) }); cfg = norm(r); try { localStorage.removeItem('tcSite'); } catch (x) {} say('Published. Everyone now sees this version of the page.', true); }
      catch (x) { say(x.message === 'Error 404' ? 'The server is missing site-config.js.' : x.message); }
    }
  });
  root.addEventListener('click', (e) => { const r = e.target.closest('[data-sel]'); if (r && !e.target.closest('button')) { sel = +r.dataset.sel; picked = null; tab = 'design'; drawSel(); panel(); } });
  $('#edw').onchange = (e) => { W = +e.target.value; $('#edframe').style.width = W + 'px'; };
  root.addEventListener('input', (e) => {
    const i = e.target, b = cur();
    if (i.dataset.f && b) { const f = i.dataset.f; push(f + b.id); b[f] = i.type === 'number' || i.type === 'range' ? Number(i.value) || 0 : (['fw'].includes(f) ? Number(i.value) : i.value); if (['x', 'y', 'w', 'h'].includes(f)) place(b); else { fw.tcSite.render(cfg.blocks); drawSel(); } }
    else if (i.dataset.e && picked) {
      const p = i.dataset.e; push('e' + p + picked.sel);
      if (p === 'text') { setText(picked.sel, i.value); }
      else if (p === 'hide') setProp(picked.sel, 'display', i.checked ? 'none' : '');
      else if (p === 'font-size' || p === 'border-radius') setProp(picked.sel, p, i.value === '' ? '' : i.value + 'px');
      else setProp(picked.sel, p, i.value);
      applyAllKeep();
    }
    else if (i.dataset.v) { push('v' + i.dataset.v); cfg.vars[i.dataset.v] = i.value; fw.tcSite.apply(cfg); drawSel(); }
    else if (i.dataset.p) { push('t'); cfg.title = i.value; fw.tcSite.apply(cfg); drawSel(); }
    else if (i.dataset.hide) { push(); const s = new Set(cfg.hideTabs || []); i.checked ? s.add(i.dataset.hide) : s.delete(i.dataset.hide); cfg.hideTabs = [...s]; fw.tcSite.apply(cfg); drawSel(); }
  });
  function applyAllKeep() { if (!fw || !fw.tcSite) return; fw.tcSite.apply(cfg); drawSel(); }  // keeps the side panel as it is while typing

  window.__edKey = (e) => {
    const tg = e.target && e.target.tagName; if (tg === 'INPUT' || tg === 'TEXTAREA' || tg === 'SELECT') return;
    const k = e.key.toLowerCase(), mod = e.ctrlKey || e.metaKey;
    if (mod && k === 'z') { e.preventDefault(); e.shiftKey ? doRedo() : doUndo(); }
    else if (mod && k === 'y') { e.preventDefault(); doRedo(); }
    else if (mod && k === 'd') { e.preventDefault(); dup(); }
    else if ((k === 'delete' || k === 'backspace') && cur()) { e.preventDefault(); remove(); }
    else if (k.startsWith('arrow') && cur()) { e.preventDefault(); const b = cur(), s = e.shiftKey ? 10 : 1; push('nudge'); if (k === 'arrowleft') b.x -= s; if (k === 'arrowright') b.x += s; if (k === 'arrowup') b.y = Math.max(0, b.y - s); if (k === 'arrowdown') b.y += s; place(b); }
  };
  document.addEventListener('keydown', window.__edKey);
  panel();
}
