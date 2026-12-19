(function(){
  var toast=document.getElementById('toast');
  function notify(msg){if(!toast)return;toast.textContent=msg;toast.classList.add('show');setTimeout(function(){toast.classList.remove('show')},1800)}
  document.querySelectorAll('[data-copy-target]').forEach(function(btn){btn.addEventListener('click',function(){var el=document.getElementById(btn.dataset.copyTarget);if(!el)return;navigator.clipboard.writeText(el.textContent).then(function(){notify('Copied to clipboard')})})});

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
    if(pagination){
      pagination.innerHTML='';
      for(var i=1;i<=pages;i++){
        var b=document.createElement('button');
        b.className='page-btn'+(i===page?' active':'');
        b.textContent=i;
        b.onclick=function(){page=Number(this.textContent);render()};
        pagination.appendChild(b);
      }
    }
  }

  [search,status,severity,type].forEach(function(el){if(el)el.addEventListener('input',function(){page=1;render()})});
  var clear=document.getElementById('clear-filters');
  if(clear) clear.onclick=function(){search.value='';status.value='';severity.value='';type.value='';page=1;render()};

  table.querySelectorAll('th[data-sort]').forEach(function(th){
    th.onclick=function(){
      var key=th.dataset.sort, dir=th.dataset.dir==='1'?-1:1;
      th.dataset.dir=dir;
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

  /* Charts — palette matched to design system */
  var data=window.WEBPROOF_REPORT||{}, sum=data.summary||{};
  if(window.Chart){
    var gridColor = '#1f2937';
    var tickColor = '#6b7280';
    var common={
      plugins:{legend:{labels:{color:tickColor,font:{family:'Inter'}}}},
      scales:{
        x:{ticks:{color:tickColor},grid:{color:gridColor}},
        y:{ticks:{color:tickColor},grid:{color:gridColor}}
      }
    };
    function chart(id,type,labels,values,colors){
      var el=document.getElementById(id);
      if(!el) return;
      new Chart(el,{
        type:type,
        data:{labels:labels,datasets:[{data:values,backgroundColor:colors,borderWidth:0}]},
        options:{responsive:true,maintainAspectRatio:false,plugins:common.plugins,scales:type==='doughnut'?{}:common.scales}
      });
    }
    var bs=sum.by_status||{}, bv=sum.by_severity||{}, bt=sum.by_type||{};
    chart('status-chart','doughnut',Object.keys(bs),Object.values(bs),
      ['#00d4aa','#fbbf24','#60a5fa','#9ca3af','#f87171']);
    chart('severity-chart','bar',Object.keys(bv),Object.values(bv),
      ['#f87171','#fb923c','#fbbf24','#34d399']);
    chart('type-chart','bar',Object.keys(bt),Object.values(bt),
      ['#818cf8']);
  }
})();
