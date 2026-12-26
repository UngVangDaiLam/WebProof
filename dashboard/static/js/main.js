(function(){
  var toast=document.getElementById('toast');
  function notify(msg){if(!toast)return;toast.textContent=msg;toast.classList.add('show');setTimeout(function(){toast.classList.remove('show')},1800)}
  document.querySelectorAll('[data-copy-target]').forEach(function(btn){btn.addEventListener('click',function(){var el=document.getElementById(btn.dataset.copyTarget);if(!el)return;navigator.clipboard.writeText(el.textContent).then(function(){notify(toast.dataset.copied)})})});

  /* Khối "Đã chứng minh": nội dung do server dựng sẵn, JS chỉ đổi mục đang mở. */
  var tabs=Array.from(document.querySelectorAll('.stage-list [role=tab]'));
  function openProof(n,focus){
    n=(n+tabs.length)%tabs.length;
    tabs.forEach(function(tab,i){
      tab.setAttribute('aria-selected',i===n?'true':'false');
      tab.tabIndex=i===n?0:-1;
      document.getElementById(tab.getAttribute('aria-controls')).hidden=i!==n;
    });
    if(focus) tabs[n].focus();
  }
  tabs.forEach(function(tab,i){
    tab.onclick=function(){openProof(i)};
    tab.onkeydown=function(e){
      var to={ArrowDown:i+1,ArrowRight:i+1,ArrowUp:i-1,ArrowLeft:i-1,Home:0,End:tabs.length-1}[e.key];
      if(to!==undefined){e.preventDefault();openProof(to,true)}
    };
  });
  document.querySelectorAll('[data-next-proof]').forEach(function(btn,i){btn.onclick=function(){openProof(i+1,true)}});

  var table=document.getElementById('findings-table');
  if(!table) return;
  var tbody=table.querySelector('tbody'),
      rows=Array.from(tbody.querySelectorAll('tr')),
      search=document.getElementById('search'),
      status=document.getElementById('filter-status'),
      severity=document.getElementById('filter-severity'),
      type=document.getElementById('filter-type'),
      count=document.getElementById('result-count'),
      pagination=document.getElementById('pagination'),
      page=1, pageSize=20;

  var CI={};
  try{ CI=JSON.parse(document.getElementById('chart-i18n').textContent); }catch(e){}
  var strip=document.querySelector('.strip'),
      statusBtns=Array.from(document.querySelectorAll('[data-status-filter]'));

  function filtered(){
    var q=(search.value||'').toLowerCase();
    return rows.filter(function(r){
      return(!q||r.textContent.toLowerCase().indexOf(q)>-1)
        &&(!status.value||r.dataset.status===status.value)
        &&(!severity.value||r.dataset.severity===severity.value)
        &&(!type.value||r.dataset.type===type.value);
    });
  }

  function render(){
    var list=filtered(), pages=Math.max(1,Math.ceil(list.length/pageSize));
    page=Math.min(page,pages);
    rows.forEach(function(r){r.style.display='none'});
    list.slice((page-1)*pageSize,page*pageSize).forEach(function(r){r.style.display=''});
    if(count) count.textContent=list.length;
    document.getElementById('no-result').hidden=list.length>0;
    if(strip) strip.dataset.on=status.value;
    statusBtns.forEach(function(b){b.setAttribute('aria-pressed',b.dataset.statusFilter===status.value?'true':'false')});
    if(pagination) renderPagination(pages,list.length);
  }

  /* Condensed pagination: first, prev, a window around the current page, next, last.
     A flat list of every page overflowed the row once a scan produced 20+ pages. */
  function pageNumbers(pages,cur){
    if(pages<=7){var all=[];for(var i=1;i<=pages;i++)all.push(i);return all;}
    var out=[1], from=Math.max(2,cur-1), to=Math.min(pages-1,cur+1);
    if(cur<=3){from=2;to=4;}
    if(cur>=pages-2){from=pages-3;to=pages-1;}
    if(from>2) out.push('gap');
    for(var p=from;p<=to;p++) out.push(p);
    if(to<pages-1) out.push('gap');
    out.push(pages);
    return out;
  }

  function renderPagination(pages,totalRows){
    pagination.innerHTML='';
    function go(n){return function(){page=n;render();window.scrollTo({top:document.getElementById('findings-table').offsetTop-80,behavior:'smooth'})}}
    function stepBtn(text,target,disabled){
      var b=document.createElement('button');
      b.className='page-btn page-step';
      b.textContent=text;
      b.disabled=disabled;
      if(!disabled) b.onclick=go(target);
      return b;
    }
    if(pages>1){
      pagination.appendChild(stepBtn(CI.prev,page-1,page<=1));
      pageNumbers(pages,page).forEach(function(n){
        if(n==='gap'){
          var s=document.createElement('span');
          s.className='page-gap'; s.textContent='…';
          pagination.appendChild(s);
          return;
        }
        var b=document.createElement('button');
        b.className='page-btn'+(n===page?' active':'');
        b.textContent=n;
        b.onclick=go(n);
        pagination.appendChild(b);
      });
      pagination.appendChild(stepBtn(CI.next,page+1,page>=pages));
    }
    var info=document.createElement('span');
    info.className='page-info';
    var from=totalRows?((page-1)*pageSize+1):0, to=Math.min(page*pageSize,totalRows);
    info.textContent=CI.info.replace('{from}',from).replace('{to}',to).replace('{total}',totalRows);
    pagination.appendChild(info);
  }

  [search,status,severity,type].forEach(function(el){if(el)el.addEventListener('input',function(){page=1;render()})});
  var clear=document.getElementById('clear-filters');
  if(clear) clear.onclick=function(){search.value='';status.value='';severity.value='';type.value='';page=1;render()};

  statusBtns.forEach(function(b){b.onclick=function(){
    status.value=status.value===b.dataset.statusFilter?'':b.dataset.statusFilter; page=1; render();
  }});

  var showVerified=document.getElementById('show-verified');
  if(showVerified) showVerified.onclick=function(){
    clear.onclick(); status.value='verified'; render();
    status.focus({preventScroll:true});
    table.closest('.findings-panel').scrollIntoView();
  };

  /* Sort controls are <button>s inside the <th>, so Enter/Space work for free
     and no keydown handler is needed. aria-sort on the header tells a screen
     reader which column is sorted and which way. */
  table.querySelectorAll('button.th-sort').forEach(function(btn){
    btn.onclick=function(){
      var th=btn.closest('th');
      var key=btn.dataset.sort, dir=btn.dataset.dir==='1'?-1:1;
      btn.dataset.dir=dir;
      table.querySelectorAll('th[aria-sort]').forEach(function(o){
        if(o!==th) o.removeAttribute('aria-sort');
      });
      th.setAttribute('aria-sort', dir===1?'ascending':'descending');
      rows.sort(function(a,b){
        var av=key==='cvss'?+a.dataset.cvss:key==='severity'?({Critical:4,High:3,Medium:2,Low:1,Unrated:0}[a.dataset.severity]||0):a.dataset[key==='type'?'type':'status'];
        var bv=key==='cvss'?+b.dataset.cvss:key==='severity'?({Critical:4,High:3,Medium:2,Low:1,Unrated:0}[b.dataset.severity]||0):b.dataset[key==='type'?'type':'status'];
        return av<bv?-dir:av>bv?dir:0;
      });
      rows.forEach(function(r){tbody.appendChild(r)});
      render();
    };
  });

  document.addEventListener('keydown',function(e){
    if(e.key==='/'&&document.activeElement!==search){e.preventDefault();search.focus()}
    if(e.key==='Escape'&&document.activeElement===search){search.value='';render();search.blur()}
    if((e.key==='j'||e.key==='k')&&document.activeElement!==search){
      var list=filtered(), n=e.key==='j'?1:-1;
      page=Math.max(1,Math.min(Math.ceil(list.length/pageSize),page+n));
      render();
    }
  });
  render();

  /* Charts.
     Colours are looked up BY KEY, never by position: the old positional arrays
     painted `verified` grey and `observed` proof-green, and swapped Low/Medium. */
  var data=window.WEBPROOF_REPORT||{}, sum=data.summary||{};
  function drawCharts(){
    var css=getComputedStyle(document.documentElement);
    function token(name){ return css.getPropertyValue(name).trim(); }
    var gridColor=token('--border'), tickColor=token('--text-2');
    var STATUS_COLORS={verified:token('--verified'),suspected:token('--suspected'),observed:token('--observed'),unconfirmed:token('--unconfirmed'),refuted:token('--refuted')};
    var SEVERITY_COLORS={Critical:token('--sev-crit'),High:token('--sev-high'),Medium:token('--sev-med'),Low:token('--sev-low'),Unrated:token('--sev-none')};
    var STATUS_ORDER=['verified','suspected','observed','unconfirmed','refuted'];
    var SEVERITY_ORDER=['Critical','High','Medium','Low','Unrated'];

    function ordered(obj,order){
      var keys=Object.keys(obj||{});
      keys.sort(function(a,b){
        var ia=order.indexOf(a), ib=order.indexOf(b);
        if(ia<0) ia=order.length; if(ib<0) ib=order.length;
        return ia-ib;
      });
      return keys;
    }
    function paint(keys,map,fallback){
      return keys.map(function(k){ return map[k]||fallback; });
    }

    var bs=sum.by_status||{}, bv=sum.by_severity||{}, bt=sum.by_type||{};

    // Status — doughnut, legend below so the ring is not squeezed to one side.
    function label(k){ return CI[k]||k; }
    function wrapLabel(k){ var v=label(k); return v.indexOf(' ')>0?v.split(' '):v; }

    var sKeys=ordered(bs,STATUS_ORDER);
    var statusEl=document.getElementById('status-chart');
    if(statusEl && sKeys.length) new Chart(statusEl,{
      type:'doughnut',
      data:{labels:sKeys.map(label),datasets:[{data:sKeys.map(function(k){return bs[k]}),
        backgroundColor:paint(sKeys,STATUS_COLORS,token('--unconfirmed')),borderWidth:0}]},
      options:{responsive:true,maintainAspectRatio:false,cutout:'58%',
        layout:{padding:4},
        plugins:{legend:{position:'bottom',labels:{color:tickColor,boxWidth:10,boxHeight:10,
          padding:12,font:{family:'Inter',size:12},usePointStyle:true,pointStyle:'rectRounded'}}}}
    });

    // Severity — Unrated is excluded: it dwarfed the bars that matter
    // (365 of 427 on a typical scan), leaving Critical/High invisible.
    // Its count is reported as a note under the chart instead.
    var vKeys=ordered(bv,SEVERITY_ORDER).filter(function(k){return k!=='Unrated'});
    var noteEl=document.getElementById('severity-note');
    if(noteEl){
      var unrated=bv.Unrated||0;
      var tpl=unrated===1?CI.note_one:CI.note_many;
      noteEl.textContent=unrated&&tpl?tpl.replace('{n}',unrated):'';
    }
    var sevEl=document.getElementById('severity-chart');
    if(sevEl && vKeys.length) new Chart(sevEl,{
      type:'bar',
      data:{labels:vKeys.map(wrapLabel),datasets:[{data:vKeys.map(function(k){return bv[k]}),
        backgroundColor:paint(vKeys,SEVERITY_COLORS,token('--sev-none')),borderWidth:0,borderRadius:3,maxBarThickness:46}]},
      options:{responsive:true,maintainAspectRatio:false,
        plugins:{legend:{display:false},tooltip:{displayColors:false}},
        scales:{x:{ticks:{color:tickColor,font:{family:'Inter',size:12},maxRotation:0,minRotation:0,autoSkip:false},grid:{display:false}},
                y:{beginAtZero:true,ticks:{color:tickColor,precision:0,font:{family:'Inter',size:12}},grid:{color:gridColor}}}}
    });

    // Vulnerability types — horizontal bars. Vertical ones overlapped their
    // labels into an unreadable diagonal smear once names got long.
    var tKeys=Object.keys(bt).sort(function(a,b){return bt[b]-bt[a]}).slice(0,12);
    var typeEl=document.getElementById('type-chart');
    if(typeEl && tKeys.length){
      typeEl.parentElement.style.height=Math.max(230,tKeys.length*26+40)+'px';
      new Chart(typeEl,{
        type:'bar',
        data:{labels:tKeys,datasets:[{data:tKeys.map(function(k){return bt[k]}),
          backgroundColor:token('--indigo'),borderWidth:0,borderRadius:3,maxBarThickness:16}]},
        options:{indexAxis:'y',responsive:true,maintainAspectRatio:false,
          plugins:{legend:{display:false},tooltip:{displayColors:false}},
          scales:{x:{beginAtZero:true,ticks:{color:tickColor,precision:0,font:{family:'Inter',size:12}},grid:{color:gridColor}},
                  y:{ticks:{color:tickColor,font:{family:'Inter',size:12},autoSkip:false,
                      callback:function(v){var s=this.getLabelForValue(v),max=Math.floor(this.chart.width/14.5);return s.length>max?s.slice(0,max-1)+'…':s}},
                     grid:{display:false}}}}
      });
    }
  }
  // Chart.js measures labels once, so Inter must be ready first or they get clipped.
  if(window.Chart) document.fonts.load('12px Inter','aăộ').then(drawCharts,drawCharts);
})();
