/**
 * The release of the router packages this build of the module was pinned to,
 * and the only one it will install without being told where to look.
 *
 * ## The trust root, and why it is here rather than on the network
 *
 * `apk add --allow-untrusted` plus a sha256 taken from the same download only
 * proves the bytes arrived intact - it says nothing about who sent them. So
 * each way of installing has its own root, and this is the root of the one an
 * ordinary user takes:
 *
 * | Source | Trusted because |
 * |---|---|
 * | pinned | the hashes below are compiled into this module release |
 * | GitHub, by the router | the manifest is signed, and the agent has the key |
 * | a `.apkbundle` file | the person chose the file |
 * | a path on the router | it is already on the router |
 *
 * The files are downloaded by the app and sent to the router (`download.ts`),
 * and a hash here is checked twice: in the app before anything is sent, and on
 * the router before `apk add` runs. The second is the one that counts, because
 * it reads the copy that is installed. So a mirror, a proxy or a compromised
 * release cannot substitute a package: it would have to substitute this file,
 * which means shipping a different module.
 *
 * ## Why the list can be empty
 *
 * It is written by `npm run pin:packages`, which reads a published
 * `bm-packages.json` and rewrites the constants below. It is empty in a
 * checkout where no package release has been published yet, and the pinned
 * source then refuses by name and points at a bundle file or a path on the
 * router - which both work.
 * An invented hash would be worse than an empty list in every direction: it
 * cannot install, and it cannot say why.
 */

export interface PinnedPackage {
  /** Exactly as `packages/` names it, which is what the router installs. */
  name: string
  /** The file on the release, appended to `PINNED_BASE`. */
  file: string
  sha256: string
  size: number
  /** Absent on legacy manifests; portable packages explicitly say all in schema 2. */
  arch?: string
  default?: boolean
}

/** The package release these hashes came from. Empty when nothing is pinned. */
export const PINNED_RELEASE = "3.0.0"

/**
 * Where the files below live: one directory, one release. GitHub answers with a
 * redirect to another host. The download follows it and refuses the file unless
 * the address it ends at is https.
 */
export const PINNED_BASE = "https://github.com/FireStarsSoft/Bored-Manager-OpenWRT/releases/download/pkg-v3.0.0/"

/**
 * Written by `npm run pin:packages`. Order is install order, which matters:
 * `bm-agent` first, because everything else declares itself to it.
 */
export const PINNED_PACKAGES: readonly PinnedPackage[] = [
  {
    name: 'bm-agent',
    file: 'bm-agent-3.0.0-r1.apk',
    sha256: '3250908d8d81b27570f9f3f850b8fb1268a80f19b9473145f9ddb69341a4f053',
    size: 698199,
    arch: 'all'
  },
  {
    name: 'bm-native',
    file: 'bm-native-3.0.0-r1_aarch64_generic.apk',
    sha256: '5f2c075fc3e9952173cb018647d4a22b8b12deb9ab370d4c2e02d10f3f270006',
    size: 15396,
    arch: 'aarch64_generic',
    default: false
  },
  {
    name: 'bm-native',
    file: 'bm-native-3.0.0-r1_x86_64.apk',
    sha256: '5bfa0fc336c96db1e40931dd6cc15b288acd644200fda894128b7bb0f528b06e',
    size: 14299,
    arch: 'x86_64',
    default: false
  },
  {
    name: 'bm-pppoe-pool',
    file: 'bm-pppoe-pool-3.0.0-r1.apk',
    sha256: '2c7ff3ba0c9e8827b00ba98517e7a24755b616af0bf8556e80ba1c074be9f1c8',
    size: 131461,
    arch: 'all'
  },
  {
    name: 'bm-ui',
    file: 'bm-ui-3.0.0-r1.apk',
    sha256: '7cea4e95c30466ccc1db750cdd69b53b6b3dd263f31a51b5a39a9ab73d7a868e',
    size: 383735,
    arch: 'all'
  },
  {
    name: 'bm-wanbind',
    file: 'bm-wanbind-3.0.0-r1.apk',
    sha256: '8473f3b7b065ce0b62120949f7c002d8d780e681da107932eab94c72555a3e47',
    size: 347991,
    arch: 'all'
  },
  {
    name: 'luci-app-bm',
    file: 'luci-app-bm-3.0.0-r1.apk',
    sha256: 'bea95c4ef13603462381962d6d664aff30e637cd3418ed9939fb6be1785604fb',
    size: 2832,
    arch: 'all'
  }
]

/** The sentence every surface uses when there is nothing to install from here. */
export const NOTHING_PINNED =
  'This build of the module has no pinned package release, so there is nothing for it to download. Install from a bundle file or a path on the router instead, or update the module.'

export function hasPinnedRelease(): boolean {
  return PINNED_PACKAGES.length > 0 && PINNED_BASE.length > 0 && PINNED_RELEASE.length > 0
}
