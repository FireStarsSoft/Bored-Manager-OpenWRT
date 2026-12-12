// Development/HTTP integration fixture only. Production installs the LuCI view.
import { readFileSync } from 'node:fs'
const view = readFileSync(new URL('../../luci-app-bm/htdocs/luci-static/resources/view/bm/open.js', import.meta.url), 'utf8')
const path = '/cgi-bin/luci/admin/services/bm'
export function luciFixture(req, res, url) {
  if (req.method !== 'GET') return false
  if (url.pathname === path) {
    res.setHeader('Content-Type', 'text/html; charset=utf-8')
    res.end(`<!doctype html><html lang="en"><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>LuCI Services fixture</title></head><body><nav aria-label="LuCI">Services → Bored Manager · Local fixture</nav><main id="luci"></main><script type="module" src="/ci/luci-fixture.js"></script></body></html>`)
    return true
  }
  if (url.pathname !== '/ci/luci-fixture.js') return false
  res.setHeader('Content-Type', 'text/javascript; charset=utf-8')
  res.end(`const result = await fetch('/ubus', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({jsonrpc:'2.0', id:1, method:'call', params:['00000000000000000000000000000000','session','login',{username:'root',password:'mock'}]})}).then(r=>r.json());
const sid = result.result[1].ubus_rpc_session;
const rpc = {getSessionID:()=>sid, getBaseURL:()=>'/ubus'};
const L = {url: path=>'/cgi-bin/luci/'+path};
const _ = value=>value;
function E(tag, attrs, children=[]) { const node=document.createElement(tag); for(const [k,v] of Object.entries(attrs)) node.setAttribute(k,v); for(const child of typeof children==='string'?[children]:children) node.append(child); return node; }
const view = {extend:value=>value};
const host = (function(){${view}\n})();
document.getElementById('luci').append(host.render());`)
  return true
}
