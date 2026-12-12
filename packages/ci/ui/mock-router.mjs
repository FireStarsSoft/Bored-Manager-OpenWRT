// mock-router.mjs - the Vite plugin that puts `fake-rpc.mjs`'s router behind
// `/ubus` for `npm run ui:dev` (the sources) and `npm run ui:preview` (the
// built bundle, CSP and all). It does nothing in a build.
//
// A scenario is picked by opening the page with `?scenario=<name>` - one of
// `default`, `stopped` (the daemons are not published; rpcd still is),
// `5000` (every list the pages page through is 5000 rows long), `refusals`
// (every change is refused with a reason and findings, and every read still
// answers), `slow` (every daemon call takes 21 s, past the page's 20 s
// ceiling) and `expired` (a session lasts 15 s). The choice rides in a cookie
// this plugin sets, so the page's own requests carry it without the page
// knowing a mock exists; `?scenario=default` goes back. Sign in as
// `root` / `mock`.

import { answers } from './mock-answers.mjs'
import { luciFixture } from './luci-fixture.mjs'
import { createFakeRouter, MOCK_LOGIN, SCENARIOS } from './fake-rpc.mjs'

const COOKIE = 'bm-mock-scenario'
const MAX_BODY = 65_536

function scenarioOf(req) {
  const found = /(?:^|;\s*)bm-mock-scenario=([A-Za-z0-9-]+)/.exec(req.headers.cookie ?? '')
  return found && SCENARIOS.includes(found[1]) ? found[1] : 'default'
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0
    const chunks = []
    req.on('data', (chunk) => {
      size += chunk.length
      if (size > MAX_BODY) {
        reject(new Error('body over 64 KB'))
        req.destroy()
        return
      }
      chunks.push(chunk)
    })
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    req.on('error', reject)
  })
}

/** One router per scenario, kept for the dev server's life, so sessions survive a page reload. */
export function middleware() {
  const routers = new Map()
  const routerFor = (scenario) => {
    if (!routers.has(scenario)) routers.set(scenario, createFakeRouter({ answers, scenario }))
    return routers.get(scenario)
  }

  return async (req, res, next) => {
    const url = new URL(req.url ?? '/', 'http://mock')
    const asked = url.searchParams.get('scenario')
    if (asked && SCENARIOS.includes(asked) && req.method === 'GET') {
      res.setHeader('Set-Cookie', `${COOKIE}=${asked}; Path=/; SameSite=Strict`)
      req.headers.cookie = `${COOKIE}=${asked}`
    }
    if (luciFixture(req, res, url)) return
    if (url.pathname !== '/ubus') return next()
    if (req.method !== 'POST') {
      res.statusCode = 400
      res.end('Bad Request')
      return
    }
    let body
    try {
      body = await readBody(req)
    } catch {
      res.statusCode = 200
      res.setHeader('Content-Type', 'application/json')
      res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }))
      return
    }
    try {
      const answer = await routerFor(scenarioOf(req)).handle(body)
      res.statusCode = 200
      res.setHeader('Content-Type', 'application/json')
      res.end(JSON.stringify(answer))
    } catch (error) {
      // A fixture that broke the contract: say so loudly in the terminal, and
      // answer the page the way a daemon that fell over would.
      console.error(`mock router: ${error.message}`)
      res.statusCode = 200
      res.setHeader('Content-Type', 'application/json')
      res.end(JSON.stringify({ jsonrpc: '2.0', id: null, result: [9] }))
    }
  }
}

export function mockRouter() {
  const say = (server) =>
    server.httpServer?.once('listening', () => {
      console.log(`  mock router: /ubus answered by packages/ci/ui/fake-rpc.mjs - sign in as ${MOCK_LOGIN.username} / ${MOCK_LOGIN.password}; ?scenario=${SCENARIOS.join('|')}`)
    })
  return {
    name: 'bm-ui-mock-router',
    configureServer(server) {
      say(server)
      server.middlewares.use(middleware())
    },
    configurePreviewServer(server) {
      say(server)
      server.middlewares.use(middleware())
    }
  }
}
