// Stub of ucode-mod-digest for the compile-time syntax check. See ../README.md.
//
// Inert, like every other file in this directory, and here that is not merely
// the house rule - it is the only honest answer available. `sha256_file(path)`
// hashes a file, and the pinned check build is configured with
// `-DFS_SUPPORT=OFF` (`scripts/check-ucode.sh:139`) as well as
// `-DDIGEST_SUPPORT=OFF` (`:142`), so nothing on this search path can open one:
// the `fs` a probe sees is `packages/ci/fakes/fs.uc`, an in-memory store that a
// stub may not reach into. A stub that answered a plausible-looking digest
// would be a stub that let `api/fetch.sha256File`'s shape check pass while
// hashing nothing at all, which is exactly the comparison
// `update.uc:404-405` makes against a signed manifest.
//
// So the whole surface answers null, `api/fetch.sha256File` refuses null (and
// says so in `logread`), and the digest that a probe asserts a known vector
// against is the one it injects through `api/fetch.attach({digest})`.
//
// The function list is transcribed from `ucode-src/lib/digest.c:350-367`. The
// eight names under `HAVE_DIGEST_EXTENDED` (`:358-365` - md2, md4, sha384,
// sha512 and their `_file` forms) are present here because a router's
// `ucode-mod-digest` may carry them and this file is what the tree compiles
// against; the six unconditional ones are the only ones this tree may rely on.
// Each takes exactly one argument: every registered function is a single line
// of the form `return uc_digest_calc_file(uc_fn_arg(0), SHA256File);`
// (`:269-273` is `sha256_file`'s). `uc_fn_arg(0)` appears fourteen times in the
// file and `uc_fn_arg(1)` not once - `:84, :106, :128, :151, :173, :195, :217`
// for the seven string forms and `:236, :254, :272, :291, :309, :327, :345`
// for the seven file forms - which is the whole of the evidence for the arity.
// `:37-62` is the pair of helpers those wrappers call, `uc_digest_calc_data`
// and `uc_digest_calc_file`; it is where a non-string argument and a file that
// would not read both become NULL, which is the other half of why answering
// null here is the honest stub, and it carries no `uc_fn_arg` at all.

export function md5(str) { return null; };
export function sha1(str) { return null; };
export function sha256(str) { return null; };
export function md5_file(path) { return null; };
export function sha1_file(path) { return null; };
export function sha256_file(path) { return null; };

export function md2(str) { return null; };
export function md4(str) { return null; };
export function sha384(str) { return null; };
export function sha512(str) { return null; };
export function md2_file(path) { return null; };
export function md4_file(path) { return null; };
export function sha384_file(path) { return null; };
export function sha512_file(path) { return null; };
