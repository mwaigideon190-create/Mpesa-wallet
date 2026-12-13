/* Trade coin site settings: loads what the admin saved (Admin > Editor) and applies it. Safe if the server has none.
   Exposes window.tcSite.apply(config) so the admin editor can preview changes live inside this page (/?edit=1). */
(function(){
  var D=document.documentElement,setVars=[],EDIT=/[?&]edit=1/.test(location.search);
  var HEX=/^#[0-9a-f]{6}$/i,URL_OK=/^(https:\/\/|\/)[^\s"'<>]{1,400}$/,LINK_OK=/^(https:\/\/|\/|#)[^\s"'<>]{0,300}$/;
  function stage(){
    var s=document.getElementById('tcStage');if(s)return s;
    var w=document.createElement('div');w.id='tcBlocks';w.style.cssText='position:absolute;left:0;top:0;width:100%;height:0;z-index:50;pointer-events:none';
    s=document.createElement('div');s.id='tcStage';s.style.cssText='position:relative;max-width:520px;margin:0 auto;height:0';
    w.appendChild(s);(document.body||D).appendChild(w);return s;}
  function mk(b){
    var link=!EDIT&&b.t==='btn'&&LINK_OK.test(b.link||''),e=document.createElement(link?'a':'div');
    e.className='tcb';e.setAttribute('data-id',b.id);if(link)e.href=b.link;
    var st=e.style;st.position='absolute';st.left=b.x+'px';st.top=b.y+'px';st.width=b.w+'px';st.height=b.h+'px';st.boxSizing='border-box';
    st.opacity=b.hide&&EDIT?.3:b.o;st.zIndex=b.z||1;st.transform=b.rot?'rotate('+b.rot+'deg)':'';st.pointerEvents='auto';
    if(b.hide&&!EDIT)st.display='none';
    st.display=st.display||'flex';st.alignItems='center';st.justifyContent=b.al==='left'?'flex-start':b.al==='right'?'flex-end':'center';
    st.fontSize=b.fs+'px';st.fontWeight=b.fw;st.color=b.col;st.textAlign=b.al||'center';st.overflow='hidden';st.textDecoration='none';
    st.background=b.fill&&b.fill!=='transparent'?b.fill:'transparent';st.borderRadius=b.t==='circle'?'50%':(b.r||0)+'px';
    if(b.bw)st.border=b.bw+'px solid '+(b.bc||'#fff');
    if(b.t==='btn'){st.cursor='pointer';st.padding='0 10px';if(!st.background||st.background==='transparent')st.background='#2b6aee';}
    if(b.t==='line'){st.background=b.fill&&b.fill!=='transparent'?b.fill:(b.col||'#fff');st.borderRadius=(b.r||0)+'px';}
    if(b.t==='img'){if(URL_OK.test(b.src||'')){var i=document.createElement('img');i.src=b.src;i.alt='';i.draggable=false;i.style.cssText='width:100%;height:100%;object-fit:cover;pointer-events:none';e.appendChild(i);}else e.textContent='image';}
    else if(b.t!=='box'&&b.t!=='line')e.textContent=b.txt||'';
    return e;}
  function render(blocks){
    var s=stage();s.textContent='';(blocks||[]).forEach(function(b){try{s.appendChild(mk(b))}catch(x){}});}
  function apply(c){
    if(!c)return;
    var l=parseInt(c.layout,10);if(l>=1&&l<=10)D.setAttribute('data-layout',l);
    setVars.forEach(function(k){D.style.removeProperty('--'+k)});setVars=[];
    var v=c.vars||{};for(var k in v)if(/^[a-z-]+$/.test(k)&&HEX.test(v[k])){D.style.setProperty('--'+k,v[k]);setVars.push(k);}
    var css=String(c.css||'').slice(0,20000);
    (c.styles||[]).forEach(function(r){var sel=String(r.sel||'');if(!sel||/[{}<>]/.test(sel))return;
      var d=String(r.css||'').split(';').map(function(x){return x.trim()}).filter(Boolean).map(function(x){return x+' !important'}).join(';');
      if(d)css+='\n'+sel+'{'+d+'}';});
    var s=document.getElementById('tcCss')||document.head.appendChild(Object.assign(document.createElement('style'),{id:'tcCss'}));s.textContent=css;
    function t(){
      (c.texts||[]).forEach(function(r){try{if(!r.sel)return;document.querySelectorAll(r.sel).forEach(function(e){e.textContent=r.text})}catch(x){}});
      if(c.title)document.title=c.title;
      (c.hideTabs||[]).forEach(function(n){document.querySelectorAll('[data-tab="'+n+'"]').forEach(function(e){e.style.display='none'})});
      render(c.blocks);}
    if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',t);else t();
    if(!EDIT)addEventListener('load',function(){setTimeout(t,1500)});
  }
  window.tcSite={apply:apply,render:render,edit:EDIT};
  var cached;try{cached=JSON.parse(localStorage.getItem('tcSite')||'null')}catch(e){}
  if(!EDIT)apply(cached);
  var q=location.search.match(/[?&]layout=(\d+)/);if(q)apply({layout:q[1]});   // preview: /?layout=5
  fetch('/site/config',{cache:'no-store'}).then(function(r){return r.ok?r.json():null}).then(function(c){if(c&&c.layout){try{localStorage.setItem('tcSite',JSON.stringify(c))}catch(e){}window.tcCfg=c;if(!EDIT)apply(c);}}).catch(function(){});
})();
