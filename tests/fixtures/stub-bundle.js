// URL forms from atvloadly v0.9.3's compiled frontend: all relative to the page.
const Io={},Ud="./",ye=function(t,e){return e.map(n=>`${Ud}${n}`)};
const qe={href:"#/",class:"btn btn-ghost rounded-btn atv-brand min-w-0"};
function iconUrl(e){return e.icon?`apps/${e.ID}/icon`:"img/dummy.jpg"}
function logUrl(e){return`apps/${e.ID}/log`}
function customIcon(e){return`apps/${e}/custom-icon`}
function Fe(p){const u=new URL(String(p).replace(/^\/+/,""),location.href);u.protocol=u.protocol==="https:"?"wss:":"ws:";u.hash="";return u.href}
const ws1=new WebSocket(Fe("ws/tools/scan"));
const ws2=new WebSocket(Fe("ws/install"));
const l=er.create({baseURL:"./",timeout:5e3});
const api={getVersion:()=>l({url:"/api/version",method:"get"}),refresh:id=>l({url:`/api/apps/${id}/refresh`,method:"post"})};
