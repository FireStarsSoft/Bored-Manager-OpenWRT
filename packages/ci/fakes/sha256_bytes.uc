// Pure test helper copied from the existing update probe, checked against FIPS vectors.
// No OS calls or fake digest constants; the caller supplies the bytes.

const MASK = 0xffffffff;

// FIPS 180-4 Section 4.2.2, the same table `packages/ci/probes/api-fetch.uc`
// carries - copied rather than imported so this file does not reach across
// into another probe, and kept identical on purpose: two independent SHA-256
// implementations that quietly disagreed would be a worse trap than one.
const K = [
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
	0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
	0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
	0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
	0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
	0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
	0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
	0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
	0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
];

function rotr(x, n) {
	return ((x >> n) | (x << (32 - n))) & MASK;
}

/** FIPS 180-4 SHA-256 over a string, lowercase hex - the same digest a real
 * `apply()` compares against a manifest's own `sha256`, computed here rather
 * than faked, so a hash-match test is proving a real comparison and not a
 * constant that happens to equal itself. */
export function sha256Hex(text) {
	let bytes = [];

	for (let i = 0; i < length(text); i++)
		push(bytes, ord(text, i));

	let bits = length(bytes) * 8;

	push(bytes, 0x80);

	while ((length(bytes) % 64) != 56)
		push(bytes, 0);

	for (let i = 7; i >= 0; i--)
		push(bytes, (bits >> (i * 8)) & 0xff);

	let h = [ 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
		0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 ];

	for (let at = 0; at < length(bytes); at = at + 64) {
		let w = [];

		for (let i = 0; i < 16; i++) {
			let p = at + i * 4;

			push(w, ((bytes[p] << 24) | (bytes[p + 1] << 16) | (bytes[p + 2] << 8) | bytes[p + 3]) & MASK);
		}

		for (let i = 16; i < 64; i++) {
			let x = w[i - 15];
			let y = w[i - 2];
			let s0 = (rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3)) & MASK;
			let s1 = (rotr(y, 17) ^ rotr(y, 19) ^ (y >> 10)) & MASK;

			push(w, (w[i - 16] + s0 + w[i - 7] + s1) & MASK);
		}

		let a = h[0];
		let b = h[1];
		let c = h[2];
		let d = h[3];
		let e = h[4];
		let f = h[5];
		let g = h[6];
		let hh = h[7];

		for (let i = 0; i < 64; i++) {
			let s1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) & MASK;
			let ch = ((e & f) ^ ((~e) & g)) & MASK;
			let t1 = (hh + s1 + ch + K[i] + w[i]) & MASK;
			let s0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) & MASK;
			let maj = ((a & b) ^ (a & c) ^ (b & c)) & MASK;
			let t2 = (s0 + maj) & MASK;

			hh = g;
			g = f;
			f = e;
			e = (d + t1) & MASK;
			d = c;
			c = b;
			b = a;
			a = (t1 + t2) & MASK;
		}

		h[0] = (h[0] + a) & MASK;
		h[1] = (h[1] + b) & MASK;
		h[2] = (h[2] + c) & MASK;
		h[3] = (h[3] + d) & MASK;
		h[4] = (h[4] + e) & MASK;
		h[5] = (h[5] + f) & MASK;
		h[6] = (h[6] + g) & MASK;
		h[7] = (h[7] + hh) & MASK;
	}

	let out = '';

	for (let one in h)
		out = out + sprintf('%08x', one);

	return out;
};
