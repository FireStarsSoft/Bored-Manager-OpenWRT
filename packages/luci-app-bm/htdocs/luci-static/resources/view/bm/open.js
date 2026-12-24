'use strict';
'require view';
'require rpc';

// React stays isolated from LuCI's CSS; LuCI owns the URL and the login.
// rpc is used only for the current session and endpoint, never daemon calls.
return view.extend({
 render: function() {
  var channel = 'bm-luci-v1', origin = window.location.origin;
  var services = L.url('admin/services/bm');
  var frame = E('iframe', {
   'title': _('Bored Manager'), 'src': '/bm/' + window.location.hash,
   'style': 'display:block;width:100%;height:calc(100dvh - 10rem);min-height:28rem;border:0;',
   'referrerpolicy': 'same-origin'
  });
  var dirty = false, connected = false, stopped = false, restoring = false;
  var route = routeOf(window.location.hash.slice(1));
  var index = Number.isInteger(window.history.state && window.history.state.bmRouteIndex) ? window.history.state.bmRouteIndex : 0;
  function routeOf(value) {
   return typeof value === 'string' && value.length <= 2048 && /^\/(?!\/)/.test(value) && !/[\r\n]/.test(value) ? value : '/';
  }
  function send(type, data) {
   if (frame.contentWindow) frame.contentWindow.postMessage(Object.assign({ channel: channel, type: type }, data || {}), origin);
  }
  function state() { return Object.assign({}, window.history.state, { bmRouteIndex: index }); }
  window.history.replaceState(state(), '', services + '#' + route);
  function visible() { send('visibility', { visible: !stopped && document.visibilityState !== 'hidden' }); }
  function init() {
   send('init', { sid: rpc.getSessionID(), rpc: rpc.getBaseURL(), services: services,
    route: route, visible: document.visibilityState !== 'hidden' });
  }
  function discard() { return !dirty || window.confirm(_('Leave this page and discard unsaved changes?')); }
  function navigate(next) {
   if (next === route || !discard()) return;
   dirty = false; route = next; index++;
   window.history.pushState(state(), '', services + '#' + route);
   send('route', { route: route });
  }
  function replaceQuery(data) {
   // A delayed child update must not undo Back/Forward or bypass dirty-page navigation.
   if (data.previous !== route || data.route.split('?')[0] !== route.split('?')[0]) {
    send('route', { route: route });
    return;
   }
   route = data.route;
   window.history.replaceState(state(), '', services + '#' + route);
   send('route', { route: route });
  }
  function historyChanged() {
   if (restoring) { restoring = false; return; }
   var next = routeOf(window.location.hash.slice(1));
   if (next === route) return;
   var nextIndex = window.history.state && window.history.state.bmRouteIndex;
   if (!discard()) {
    if (Number.isInteger(nextIndex) && nextIndex !== index) {
     restoring = true; window.history.go(index - nextIndex);
    } else window.history.replaceState(state(), '', services + '#' + route);
    return;
   }
   dirty = false; route = next;
   index = Number.isInteger(nextIndex) ? nextIndex : index + 1;
   window.history.replaceState(state(), '', services + '#' + route);
   send('route', { route: route });
  }
  function receive(event) {
   if (stopped || !frame.isConnected || event.origin !== origin || event.source !== frame.contentWindow) return;
   var data = event.data;
   if (!data || data.channel !== channel) return;
   if (data.type === 'ready') init();
   else if (data.type === 'navigate' && routeOf(data.route) === data.route) navigate(data.route);
   else if (data.type === 'replace-query' && routeOf(data.route) === data.route) replaceQuery(data);
   else if (data.type === 'dirty') dirty = data.dirty === true;
   else if (data.type === 'session-expired') window.location.reload();
   else if (data.type === 'logout' && discard()) { dirty = false; window.location.assign(L.url('admin/logout')); }
  }
  function unload(event) {
   if (dirty) { event.preventDefault(); event.returnValue = ''; }
  }
  function hidden() { send('visibility', { visible: false }); }
  function stop() {
   if (stopped) return;
   send('stop'); stopped = true; observer.disconnect();
   window.removeEventListener('message', receive);
   window.removeEventListener('popstate', historyChanged);
   window.removeEventListener('hashchange', historyChanged);
   window.removeEventListener('beforeunload', unload);
   window.removeEventListener('pagehide', hidden);
   window.removeEventListener('pageshow', init);
   document.removeEventListener('visibilitychange', visible);
  }
  var observer = new MutationObserver(function() {
   if (frame.isConnected) connected = true;
   else if (connected) stop();
  });
  observer.observe(document.documentElement, { childList: true, subtree: true });
  window.addEventListener('message', receive);
  window.addEventListener('popstate', historyChanged);
  window.addEventListener('hashchange', historyChanged);
  window.addEventListener('beforeunload', unload);
  window.addEventListener('pagehide', hidden);
  window.addEventListener('pageshow', init);
  document.addEventListener('visibilitychange', visible);
  return E('div', { 'class': 'cbi-map' }, [frame]);
 },
 handleSave: null,
 handleSaveApply: null,
 handleReset: null
});
