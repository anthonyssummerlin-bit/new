/* MMIT shell script (served from /static, offline). Command palette (Ctrl-K / Cmd-K), pinned + recent pages,
   table density toggle, per-column filters (table[data-colfilter]) and export menus. No external code. */
(function(){
'use strict';
var LS={get:function(k,d){try{return JSON.parse(localStorage.getItem('mmit.'+k))||d}catch(e){return d}},set:function(k,v){try{localStorage.setItem('mmit.'+k,JSON.stringify(v))}catch(e){}}};
function items(){var el=document.getElementById('palette-data');if(!el)return[];try{return JSON.parse(el.textContent)}catch(e){return[]}}
function esc(s){return String(s).replace(/[&<>"]/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]})}
function score(it,q){var l=it.l.toLowerCase(),s=(it.s+' '+it.g).toLowerCase();if(!q)return 1;
 if(l.indexOf(q)===0)return 100-l.length/100;var i=l.indexOf(q);if(i>0)return 80-i;if(s.indexOf(q)>=0)return 40;
 var j=0;for(var k=0;k<l.length&&j<q.length;k++)if(l[k]===q[j])j++;return j===q.length?20:0}
var all=[],byH={},open=false,bg,inp,ul,sel=0,rows=[];
function recordVisit(){var p=location.pathname,it=byH[p];if(!it)return;var r=LS.get('recent',[]).filter(function(h){return h!==p});r.unshift(p);LS.set('recent',r.slice(0,6))}
function pins(){return LS.get('pins',[]).filter(function(h){return byH[h]})}
function renderPinned(){var box=document.getElementById('pinned');if(!box)return;var P=pins();box.hidden=!P.length;
 box.innerHTML=P.length?'<span class="subh">Pinned</span>'+P.map(function(h){var it=byH[h];return '<a href="'+esc(h)+'"'+(h===location.pathname?' class="on"':'')+'>'+esc(it.l)+'</a>'}).join(''):''}
function build(){var q=inp.value.trim().toLowerCase(),out=[],P=pins();
 if(!q){if(P.length)out.push({hd:'Pinned'});P.forEach(function(h){out.push(byH[h])});
  var R=LS.get('recent',[]).filter(function(h){return byH[h]&&P.indexOf(h)<0});if(R.length)out.push({hd:'Recent'});R.forEach(function(h){out.push(byH[h])});
  out.push({hd:'All pages'});all.forEach(function(it){out.push(it)})}
 else{all.map(function(it){return[score(it,q),it]}).filter(function(x){return x[0]>0}).sort(function(a,b){return b[0]-a[0]}).slice(0,40).forEach(function(x){out.push(x[1])});
  out.push({hd:'Records'});out.push({h:'/search?q='+encodeURIComponent(inp.value.trim()),l:'Search devices, tickets, changes and KB for "'+inp.value.trim()+'"',s:'Global search',g:'',search:true})}
 rows=out;var n=0;sel=Math.min(sel,Math.max(0,out.filter(function(x){return!x.hd}).length-1));
 ul.innerHTML=out.map(function(it){if(it.hd)return '<li class="hd" role="presentation">'+esc(it.hd)+'</li>';var i=n++;var pinned=P.indexOf(it.h)>=0;
  return '<li role="option" data-i="'+i+'" data-h="'+esc(it.h)+'"'+(i===sel?' class="sel" aria-selected="true"':'')+'><span>'+esc(it.l)+'</span><span class="s">'+esc(it.g?it.s+' › '+it.g:it.s)+'</span>'+(it.search?'':'<button type="button" class="pin'+(pinned?' on':'')+'" title="'+(pinned?'Unpin':'Pin to sidebar')+'" aria-label="Pin">'+(pinned?'★':'☆')+'</button>')+'</li>'}).join('');
 var s=ul.querySelector('li.sel');if(s&&s.scrollIntoView)s.scrollIntoView({block:'nearest'})}
function go(h){if(h){close();location.href=h}}
function show(){if(open)return;open=true;bg=document.createElement('div');bg.className='pal-bg';bg.setAttribute('role','dialog');bg.setAttribute('aria-modal','true');bg.setAttribute('aria-label','Jump to a page');
 bg.innerHTML='<div class="pal"><input type="search" placeholder="Jump to a page, or type to search records…" aria-label="Jump to a page" autocomplete="off"><ul role="listbox"></ul><div class="ft"><span>↑↓ move</span><span>Enter open</span><span>☆ pin</span><span>Esc close</span></div></div>';
 document.body.appendChild(bg);inp=bg.querySelector('input');ul=bg.querySelector('ul');sel=0;build();inp.focus();
 inp.addEventListener('input',function(){sel=0;build()});
 bg.addEventListener('mousedown',function(e){if(e.target===bg)close()});
 ul.addEventListener('click',function(e){var li=e.target.closest('li[data-h]');if(!li)return;var h=li.getAttribute('data-h');
  if(e.target.closest('.pin')){var P=LS.get('pins',[]),i=P.indexOf(h);if(i>=0)P.splice(i,1);else P.push(h);LS.set('pins',P);renderPinned();build();inp.focus();return}go(h)});
 inp.addEventListener('keydown',function(e){var cnt=ul.querySelectorAll('li[data-h]').length;
  if(e.key==='ArrowDown'){e.preventDefault();sel=(sel+1)%Math.max(cnt,1);build()}else if(e.key==='ArrowUp'){e.preventDefault();sel=(sel-1+cnt)%Math.max(cnt,1);build()}
  else if(e.key==='Enter'){e.preventDefault();var li=ul.querySelector('li.sel');if(li)go(li.getAttribute('data-h'))}else if(e.key==='Escape'){e.preventDefault();close()}})}
function close(){if(!open)return;open=false;if(bg)bg.remove();bg=null}
window.mmitPalette={open:show,close:close,items:function(){return all.slice()}};
document.addEventListener('keydown',function(e){if((e.ctrlKey||e.metaKey)&&!e.altKey&&(e.key==='k'||e.key==='K')){if(!all.length)return;e.preventDefault();open?close():show();return}
 if(e.key==='/'&&!open&&all.length&&!/INPUT|TEXTAREA|SELECT/.test((document.activeElement||{}).tagName||'')&&!(document.activeElement||{}).isContentEditable){e.preventDefault();show()}});
document.addEventListener('click',function(e){var b=e.target.closest('[data-palette-open]');if(b){e.preventDefault();show()}
 document.querySelectorAll('details.rel[open],details.xmenu[open]').forEach(function(d){if(!d.contains(e.target))d.removeAttribute('open')})});
/* density: Comfortable / Compact, saved per browser */
function density(){var d=LS.get('density','comfortable');document.body.classList.toggle('compact',d==='compact');
 document.querySelectorAll('.density button').forEach(function(b){b.classList.toggle('on',b.dataset.d===d)})}
document.addEventListener('click',function(e){var b=e.target.closest('.density button');if(b){LS.set('density',b.dataset.d);density()}});
/* per-column filters for tables marked data-colfilter (contains; =exact; !=not) */
function colfilter(t){var head=t.tHead?t.tHead.rows[0]:t.rows[0];if(!head||t.querySelector('tr.cf'))return;var cells=[].slice.call(head.cells);
 var tr=document.createElement('tr');tr.className='cf noprint';cells.forEach(function(c,i){var th=document.createElement('th');var lab=(c.textContent||'').replace(/[▲▼↑↓⇅]/g,'').trim();
  if(lab&&!c.hasAttribute('data-nofilter')){var inp=document.createElement('input');inp.type='search';inp.placeholder='filter';inp.setAttribute('aria-label','Filter '+lab);inp.dataset.col=i;th.appendChild(inp)}tr.appendChild(th)});
 head.parentNode.insertBefore(tr,head.nextSibling);var cnt=document.querySelector(t.dataset.colfilter||'#none');
 var body=[].slice.call(t.rows).filter(function(r){return r!==head&&r!==tr&&r.cells.length===cells.length&&!r.querySelector('th')});
 function apply(){var f=[].slice.call(tr.querySelectorAll('input')).filter(function(i){return i.value.trim()}).map(function(i){return[+i.dataset.col,i.value.trim().toLowerCase()]});var k=0;
  body.forEach(function(r){var m=f.every(function(x){var v=(r.cells[x[0]].innerText||'').trim().toLowerCase(),q=x[1];if(q.indexOf('!=')===0)return v!==q.slice(2);if(q[0]==='=')return v===q.slice(1);return v.indexOf(q)>=0});
   r.classList.toggle('lt-hide',!m);k+=m});if(cnt)cnt.textContent=(f.length?k+' of ':'')+body.length+' rows'}
 tr.addEventListener('input',apply);apply()}
document.addEventListener('DOMContentLoaded',function(){all=items();all.forEach(function(it){byH[it.h]=it});recordVisit();renderPinned();density();
 document.querySelectorAll('table[data-colfilter]').forEach(colfilter);
 var k=document.querySelectorAll('[data-palette-open] kbd,.gsearch .kbd');if(/Mac|iPhone|iPad/.test(navigator.platform||''))k.forEach(function(x){x.textContent='⌘ K'})});
})();
