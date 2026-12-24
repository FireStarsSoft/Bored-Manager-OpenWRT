import type { Plugin } from 'vite'

/** The mock router behind `/ubus` for `npm run ui:dev` and `npm run ui:preview` - see `mock-router.mjs`. */
export function mockRouter(): Plugin
