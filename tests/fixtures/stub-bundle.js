const Ir={},Mu="/",Ae=function(t,e){return e.map(n=>`${Mu}${n}`)};
const qe={href:"/",class:"btn btn-ghost rounded-btn atv-brand min-w-0"};
function iconUrl(e){return e.icon?`/apps/${e.ID}/icon`:"/img/dummy.jpg"}
function logUrl(e){return`/apps/${e.ID}/log`}
function customIcon(e){return`/apps/${e}/custom-icon`}
const ws1=new WebSocket(`${n}//${window.location.host}/ws/tools/scan`);
const ws2=new WebSocket(p+"//"+location.host+"/ws/install");
const api=`/api/apps/${id}/refresh`;
