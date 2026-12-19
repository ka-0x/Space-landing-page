const names=["Home","About","Our Pillars","Events","Visit","Contact"],DUR=7000;
const slides=[...document.querySelectorAll('.slide')],nav=document.getElementById('nav'),dots=document.getElementById('dots');
document.getElementById('stage').style.setProperty('--dur',DUR+'ms');document.documentElement.style.setProperty('--dur',DUR+'ms');
const durFor=i=>i===0?12000:DUR;let cur=0,timer=null,paused=false,chatOpen=false,hover=false;
names.forEach((n,i)=>{const a=document.createElement('button');a.type='button';a.textContent=n;a.onclick=()=>go(i);nav.appendChild(a);
 const d=document.createElement('button');d.className='dot';d.setAttribute('aria-label',n);d.onclick=()=>go(i);dots.appendChild(d)});
const pp=document.createElement('button');pp.className='pp';pp.textContent='Pause';pp.onclick=()=>{paused=!paused;pp.textContent=paused?'Play':'Pause';sched()};dots.appendChild(pp);
const staffNav=document.createElement('a');staffNav.textContent='Staff Login';staffNav.href='staff/dashboard.html';staffNav.className='staff-login';nav.appendChild(staffNav);
function render(){if(cur===0)showHero(0);slides.forEach((s,i)=>{s.classList.toggle('on',i===cur);s.classList.toggle('prev',i<cur)});
 [...nav.children].forEach((a,i)=>a.classList.toggle('on',i===cur));
 [...dots.querySelectorAll('.dot')].forEach((d,i)=>{d.classList.remove('on');if(i===cur){void d.offsetWidth;d.classList.add('on');d.style.setProperty('--dur',durFor(cur)+'ms')}});
 const last=cur===names.length-1;
 document.getElementById('next').textContent=last?'Back to start  ›':'Next: '+names[cur+1]+'  ›';
 document.getElementById('back').style.opacity=cur?1:.45;sched()}
function go(i){cur=(i+names.length)%names.length;render()}
const hc=[...document.querySelectorAll('.hc')],hd=[...document.querySelectorAll('.hd')];let hi=0,ht=null;
function showHero(i){hi=(i+hc.length)%hc.length;hc.forEach((e,k)=>e.classList.toggle('on',k===hi));hd.forEach((e,k)=>e.classList.toggle('on',k===hi))}
hd.forEach((e,k)=>e.onclick=()=>showHero(k));
function sched(){clearTimeout(timer);clearInterval(ht);const stop=paused||chatOpen||hover;document.body.classList.toggle('paused',stop);
 if(cur===0&&!stop)ht=setInterval(()=>showHero(hi+1),4000);if(!stop)timer=setTimeout(()=>go(cur+1),durFor(cur))}
document.getElementById('next').onclick=()=>go(cur+1);document.getElementById('back').onclick=()=>go(cur-1);
const st=document.getElementById('stage');
st.addEventListener('mouseenter',()=>{hover=true;sched()});st.addEventListener('mouseleave',()=>{hover=false;sched()});
st.addEventListener('focusin',()=>{hover=true;sched()});st.addEventListener('focusout',()=>{hover=false;sched()});
document.addEventListener('keydown',e=>{if(e.target.tagName==='INPUT'||e.target.tagName==='TEXTAREA')return;if(e.key==='ArrowRight')go(cur+1);if(e.key==='ArrowLeft')go(cur-1)});
let tx=0;st.addEventListener('touchstart',e=>tx=e.touches[0].clientX,{passive:true});
st.addEventListener('touchend',e=>{const d=e.changedTouches[0].clientX-tx;if(Math.abs(d)>60)go(cur+(d<0?1:-1))});
// ===== American Spaces data (Visit + Contact) =====
const SPACES=[
 {id:'mtaani',chip:'Mtaani · KNLS HQ',city:'Nairobi · Upper Hill',name:'American Corner Mtaani',tag:'Our home',addr:'Mezzanine Floor, KNLS Maktaba Kuu, Ngong Road, Upper Hill',map:'Kenya National Library Service Maktaba Kuu, Ngong Road, Nairobi',phone:'0183673593',phoneTxt:'0183673593',email:'acmtaanike@gmail.com',web:'https://www.facebook.com/p/American-Corner-Mtaani-61565093887159/',hours:'Mon–Fri 8:00–16:00 · Sat 9:00–13:00',sched:{1:[480,960],2:[480,960],3:[480,960],4:[480,960],5:[480,960],6:[540,780]}},
 {id:'center',chip:'American Center',city:'Nairobi · Gigiri',name:'American Center Nairobi',addr:'U.S. Embassy, United Nations Avenue, Gigiri',map:'U.S. Embassy Nairobi, United Nations Avenue, Gigiri',phone:'+254203636205',phoneTxt:'+254 20 363 6205',email:'americancenternairobi@state.gov',web:'https://ke.usembassy.gov/american-center-nairobi/'},
 {id:'moi',chip:'Moi University',city:'Nairobi · CBD',name:'American Corner Moi University',addr:'Moi University Nairobi Campus, The Bazaar Plaza, Moi Avenue',map:'The Bazaar Plaza, Moi Avenue, Nairobi',phone:'+254721302481',phoneTxt:'+254 721 302 481',email:'americancornermoi@gmail.com',web:'https://www.facebook.com/americancornermoinairobi/'},
 {id:'mombasa',chip:'Majengo',city:'Mombasa · Majengo',name:'American Corner Mombasa',addr:'MEWA Information Center, My-Tac Hall, next to Masjid Musa, Majengo',map:'American Corner, WMW6+HM, Mombasa, Kenya',phone:'+254722819795',phoneTxt:'+254 722 819 795',email:'americancornermombasa@gmail.com',web:'https://www.facebook.com/AmericancornerMombasa/'},
 {id:'nakuru',chip:'KNLS Library',city:'Nakuru',name:'American Corner Nakuru',addr:'KNLS Nakuru Branch, off Moses Mudavadi Road',map:'Kenya National Library Service Nakuru',phone:'+254720261120',phoneTxt:'+254 720 261 120',email:'americancornernakuru@gmail.com',web:'https://www.facebook.com/americancornernakuru/'},
 {id:'lamu',chip:'Sea Front',city:'Lamu · Sea Front',name:'American Corner Lamu',addr:'Lamu Museum Information Center, Mwanaarafa House, Sea Front Road',map:'Lamu Museum, Lamu',phone:'+254722572736',phoneTxt:'+254 722 572 736',email:'americancornerlamu@gmail.com',web:'https://www.facebook.com/americancornerlamu1/'}];
const $=id=>document.getElementById(id);
function openState(s){if(!s.sched)return{t:'Call ahead for hours',c:'na'};
 const n=new Date(new Date().toLocaleString('en-US',{timeZone:'Africa/Nairobi'})),r=s.sched[n.getDay()],m=n.getHours()*60+n.getMinutes();
 if(r&&m>=r[0]&&m<r[1])return{t:'Open now',c:'open'};return{t:'Closed now',c:'closed'}}
let vi=0;
function showSpace(i){vi=i;const s=SPACES[i],card=$('vxCard');
 [...$('vxChips').children].forEach((b,k)=>{b.classList.toggle('on',k===i);b.setAttribute('aria-selected',k===i)});
 card.classList.remove('swap');void card.offsetWidth;card.classList.add('swap');
 $('vxCity').textContent=s.city;$('vxName').textContent=s.name;$('vxAddr').textContent=s.addr;
 $('vxHours').textContent=s.hours||'Varies by space. Please call ahead';
 const o=openState(s);$('vxStatus').textContent=o.t;$('vxStatus').className='vx-status '+o.c;
 const q=encodeURIComponent(s.map);$('vxDir').href='https://www.google.com/maps/dir/?api=1&destination='+q;
 $('vxCall').href='tel:'+s.phone;$('vxCall').textContent='Call '+s.phoneTxt;
 const f=$('vxMap');f.classList.add('fade');setTimeout(()=>{f.src='https://www.google.com/maps?q='+q+'&z=16&output=embed'},180);f.onload=()=>f.classList.remove('fade');
 $('vxPin').textContent='★ '+s.name}
SPACES.forEach((s,i)=>{const b=document.createElement('button');b.type='button';b.setAttribute('role','tab');b.innerHTML='<b>'+s.city.split(' · ')[0]+'</b><small>'+s.chip+'</small>';b.onclick=()=>showSpace(i);$('vxChips').appendChild(b)});
showSpace(0);
// Contact directory carousel
const tr=$('cxTrack');
SPACES.forEach((s,i)=>{const c=document.createElement('article');c.className='cx-card'+(i===0?' home':'');
 c.innerHTML=(s.tag?'<span class="cx-tag">★ '+s.tag+'</span>':'')+'<small>'+s.city+'</small><h3>'+s.name+'</h3>'+
 '<a href="tel:'+s.phone+'"><i>☎</i>'+s.phoneTxt+'</a>'+
 '<a href="mailto:'+s.email+'"><i>✉</i><span>'+s.email+'</span></a>'+
 '<div class="cx-row"><a class="cx-link" href="'+s.web+'" target="_blank" rel="noopener" aria-label="Visit website" title="Visit website"><svg aria-hidden="true" focusable="false" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a15 15 0 0 1 0 18M12 3a15 15 0 0 0 0 18"/></svg></a><button type="button" class="cx-copy" data-e="'+s.email+'" aria-label="Copy email address" title="Copy email address"><svg aria-hidden="true" focusable="false" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 7 9-7"/></svg></button></div>';tr.appendChild(c)});
const copyFeedback = new WeakMap();
tr.addEventListener('click',e=>{
 const b=e.target.closest('.cx-copy');if(!b)return;
 const previous=copyFeedback.get(b);
 if(previous?.timer)clearTimeout(previous.timer);
 const state={request:Symbol(),timer:null};copyFeedback.set(b,state);
 delete b.dataset.copyFeedback;b.title='Copy email address';b.setAttribute('aria-label','Copy email address');
 const showFeedback=message=>{
  if(copyFeedback.get(b)!==state)return;
  b.dataset.copyFeedback=message;b.title=message;b.setAttribute('aria-label',message);
  state.timer=setTimeout(()=>{
   if(copyFeedback.get(b)!==state)return;
   delete b.dataset.copyFeedback;b.title='Copy email address';b.setAttribute('aria-label','Copy email address');copyFeedback.delete(b);
  },1800);
 };
 try{
  if(!navigator.clipboard?.writeText){showFeedback('Unable to copy email');return}
  Promise.resolve(navigator.clipboard.writeText(b.dataset.e)).then(()=>showFeedback('Email copied!')).catch(()=>showFeedback('Unable to copy email'));
 }catch{
  showFeedback('Unable to copy email');
 }
});
const stepW=()=>(tr.firstElementChild?.offsetWidth||240)+14;
$('cxPrev').onclick=()=>tr.scrollBy({left:-stepW(),behavior:'smooth'});$('cxNext').onclick=()=>tr.scrollBy({left:stepW(),behavior:'smooth'});
// Swipes inside these carousels should not change slides
[tr,$('vxChips')].forEach(el=>{el.addEventListener('touchstart',e=>e.stopPropagation(),{passive:true});el.addEventListener('touchend',e=>e.stopPropagation())});
// Contact form
const tps=['General','Visit & tours','Programs','Study in the U.S.','Partnerships'];let topic=tps[0];
tps.forEach((t,i)=>{const b=document.createElement('button');b.type='button';b.textContent=t;b.className=i?'':'on';b.onclick=()=>{topic=t;[...$('cxTopics').children].forEach(x=>x.classList.toggle('on',x===b))};$('cxTopics').appendChild(b)});
SPACES.forEach(s=>{const o=document.createElement('option');o.value=s.email;o.textContent=s.name+' ('+s.city.split(' · ')[0]+')';$('cfBranch').appendChild(o)});
$('cxForm').addEventListener('submit',e=>{e.preventDefault();const f=e.target;let ok=true;
 ['cfName','cfEmail','cfMsg'].forEach(id=>{const el=$(id),v=el.checkValidity();el.parentNode.classList.toggle('bad',!v);if(!v)ok=false});
 if(!ok){f.classList.remove('shake');void f.offsetWidth;f.classList.add('shake');return}
 const body=$('cfMsg').value+'\n\n— '+$('cfName').value+' ('+$('cfEmail').value+')';
 location.href='mailto:'+$('cfBranch').value+'?subject='+encodeURIComponent('['+topic+'] Message from the website')+'&body='+encodeURIComponent(body);
 $('cxDone').hidden=false});

// Events poster viewer
const eventsDialog=$('eventsDialog');
if(eventsDialog){
 document.querySelectorAll('[data-event-poster]').forEach(button=>{
  button.addEventListener('click',()=>{
   $('eventsDialogImage').src=button.dataset.eventPoster;
   $('eventsDialogImage').alt=button.dataset.eventTitle+' announcement poster';
   $('eventsDialogTitle').textContent=button.dataset.eventTitle;
   eventsDialog.showModal();
  });
 });
 $('eventsDialogClose').addEventListener('click',()=>eventsDialog.close());
 eventsDialog.addEventListener('click',e=>{
  if(e.target===eventsDialog)eventsDialog.close();
 });
}

render();
render();
