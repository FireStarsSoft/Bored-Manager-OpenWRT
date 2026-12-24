/**
 * Validate a flat ustar bundle before BusyBox tar may write any entry.
 *
 * Each pattern below has a test for a line break in front of it. The two ucode
 * builds a 25.12 router can carry read `^...$` differently on a text with a
 * break in it, and one of them passes a name because one of its lines is good
 * (`packages/bm-agent/files/usr/share/ucode/bm/lib/pattern.uc`). That module's
 * import is not possible here: this runs while the agent may not be installed.
 */
export const BUNDLE_VALIDATE_UCODE = String.raw`
import { readfile } from 'fs';
function bad(why) { warn('bundle tar refused: ' + why + '\n'); exit(1); }
function zeros(text) { for (let i = 0; i < length(text); i++) if (ord(text, i) != 0) return false; return true; }
function field(header, offset, size) { return split(substr(header, offset, size), chr(0))[0]; }
function octal(header, offset, size) {
  let text = trim(field(header, offset, size));
  if (index(text, '\n') >= 0 || !match(text, /^[0-7]+$/)) bad('invalid octal header');
  return int(text, 8);
}
let tar = readfile('bundle.tar');
if (type(tar) != 'string' || length(tar) < 1024 || length(tar) > 16777216 || length(tar) % 512) bad('invalid archive length');
let at = 0, seen = {}, ended = false, manifest = null;
while (at + 512 <= length(tar)) {
  let header = substr(tar, at, 512);
  if (zeros(header)) {
    if (length(tar) - at < 1024 || !zeros(substr(tar, at))) bad('truncated or trailing archive');
    ended = true;
    break;
  }
  let name = field(header, 0, 100);
  if (name != 'bm-packages.json' && (index(name, '\n') >= 0 || !match(name, /^[A-Za-z0-9][A-Za-z0-9._+-]*\.apk$/))) bad('entry is not a flat package filename');
  if (seen[name]) bad('duplicate entry');
  seen[name] = true;
  let kind = substr(header, 156, 1);
  if (kind != '0' && kind != chr(0)) bad('entry is not a regular file');
  if (length(field(header, 157, 100)) || length(field(header, 345, 155))) bad('link or prefix is not allowed');
  if (field(header, 257, 6) != 'ustar') bad('unsupported tar format');
  let checksum = 0;
  for (let i = 0; i < 512; i++) checksum += (i >= 148 && i < 156) ? 32 : ord(header, i);
  if (checksum != octal(header, 148, 8)) bad('header checksum');
  let size = octal(header, 124, 12);
  if (size <= 0 || size > length(tar) - at - 512) bad('entry size');
  if (name == 'bm-packages.json') {
    try { manifest = json(substr(tar, at + 512, size)); }
    catch (e) { bad('invalid manifest JSON'); }
  }
  at += 512 + int((size + 511) / 512) * 512;
}
if (!ended || !seen['bm-packages.json']) bad('missing end marker or manifest');
if (type(manifest) != 'object' || type(manifest.packages) != 'array' || !length(manifest.packages)) bad('invalid manifest package list');
let listed = { 'bm-packages.json': true };
for (let entry in manifest.packages) {
  if (type(entry) != 'object' || type(entry.file) != 'string' || listed[entry.file] || !seen[entry.file]) bad('missing or duplicate manifest entry');
  listed[entry.file] = true;
}
if (length(keys(listed)) != length(keys(seen))) bad('unlisted archive entry');
`
