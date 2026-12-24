#!/usr/bin/env node
// Installs Costorah Personal's agent (aineb-agent) from the GitHub release that matches this package's version, then
// runs `aineb-agent setup`. The same checks as scripts/install.sh: the release manifest's Ed25519 signature,
// its expiry and version, and the binary's SHA-256. No install scripts: nothing runs until
// the person runs `costorah`.
'use strict';

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const REPO = 'https://github.com/muhammedimrans/Costorah_Personal/releases';
// filled in by the release workflow; left as is in a checkout
const RELEASE_PUBKEY_FILLED = '@RELEASE_PUBKEY@';
// the DER header of an Ed25519 public key (SubjectPublicKeyInfo), before the raw 32 bytes
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const MAX_MANIFEST = 1 << 20;
const MAX_BINARY = 200 << 20;

function releasePubkey(env) {
  // only a checkout, which has no key of its own, takes one from outside
  if (RELEASE_PUBKEY_FILLED && !RELEASE_PUBKEY_FILLED.startsWith('@')) return RELEASE_PUBKEY_FILLED;
  return env.COSTORAH_RELEASE_PUBKEY || '';
}

/** The manifest target for this computer, e.g. linux-x86_64, macos-aarch64 or windows-x86_64. */
function target(platform, arch) {
  const o = { darwin: 'macos', linux: 'linux', win32: 'windows' }[platform];
  const a = { x64: 'x86_64', arm64: 'aarch64' }[arch];
  if (!o) throw new Error(`Costorah runs on macOS, Linux and Windows, not ${platform}`);
  if (!a) throw new Error(`no Costorah build for this CPU (${arch})`);
  // Windows on ARM runs the x64 build through its built-in emulation (there is no Windows arm64 build yet)
  if (o === 'windows') return 'windows-x86_64';
  return `${o}-${a}`;
}

/** Where the agent goes by default: ~/.local/bin, or %LOCALAPPDATA%\Programs\Costorah on Windows (no admin needed). */
function defaultBinDir(platform, env, home) {
  if (platform === 'win32') {
    const base = env.LOCALAPPDATA || path.win32.join(home, 'AppData', 'Local');
    return path.win32.join(base, 'Programs', 'Costorah');
  }
  return path.join(home, '.local', 'bin');
}

/** The agent's file name on this system. */
function exeName(platform) {
  return platform === 'win32' ? 'aineb-agent.exe' : 'aineb-agent';
}

/** Where to download the release from: this package's own version, or the latest release in a checkout. */
function releaseBase(env, version) {
  if (env.COSTORAH_RELEASES) return env.COSTORAH_RELEASES.replace(/\/+$/, '');
  if (!version || version.startsWith('0.0.0')) return `${REPO}/latest/download`;
  return `${REPO}/download/v${version}`;
}

/** Check the signature (when there is a key), the expiry and the version, and pick this computer's file. Throws on any
 *  problem. `wantVersion`: this package's own version, so an older signed release cannot be served in its place. */
function pickFile(manifestBytes, sigText, pubkeyB64, tgt, nowSecs, wantVersion) {
  if (pubkeyB64) {
    if (sigText == null) throw new Error('the release has no signature file; not installing');
    const raw = Buffer.from(pubkeyB64, 'base64');
    if (raw.length !== 32) throw new Error('the built-in release key is not an Ed25519 key');
    const key = crypto.createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, raw]), format: 'der', type: 'spki' });
    const sig = Buffer.from(sigText.trim(), 'base64');
    if (!crypto.verify(null, manifestBytes, key, sig)) throw new Error('the release signature does not match; not installing');
  }
  let m;
  try {
    m = JSON.parse(manifestBytes.toString('utf8'));
  } catch (e) {
    throw new Error('the release manifest is not valid JSON; not installing');
  }
  if (!Number.isInteger(m.expires_at)) throw new Error('the release manifest has no expiry; not installing');
  if (nowSecs >= m.expires_at) throw new Error('the release manifest has expired (an old copy may have been served); not installing');
  if (wantVersion && !wantVersion.startsWith('0.0.0') && m.version !== wantVersion) {
    throw new Error(`this package is version ${wantVersion} but the release says ${m.version}; not installing`);
  }
  const f = (m.files || []).find((x) => x.target === tgt);
  if (!f) throw new Error(`release ${m.version} has no build for ${tgt} yet`);
  if (!/^https:\/\//.test(f.url)) throw new Error('refusing a download that is not https');
  if (!/^[0-9a-fA-F]{64}$/.test(f.sha256 || '')) throw new Error('the release manifest has no usable checksum');
  return { version: m.version, url: f.url, sha256: f.sha256.toLowerCase() };
}

async function fetchBytes(url, max) {
  if (!/^https:\/\//.test(url)) throw new Error(`refusing ${url}: not https`);
  const r = await fetch(url, { redirect: 'follow' });
  if (!r.ok) {
    const err = new Error(`could not download ${url}: HTTP ${r.status}`);
    err.status = r.status;
    throw err;
  }
  // redirects (GitHub sends downloads to its file host) must stay on https too
  if (r.url && !/^https:\/\//.test(r.url)) throw new Error(`refusing a redirect to ${r.url}`);
  const b = Buffer.from(await r.arrayBuffer());
  if (b.length > max) throw new Error(`${url} is larger than expected; not installing`);
  return b;
}

function installedVersion(bin) {
  const r = spawnSync(bin, ['version'], { encoding: 'utf8' });
  if (r.status !== 0) return null;
  const m = /aineb-agent (\S+)/.exec(r.stdout || '');
  return m ? m[1] : null;
}

/** Put the binary in place: write next to it, then rename, so a running copy (the service) is replaced cleanly. */
function placeBinary(binDir, bytes, platform = process.platform) {
  fs.mkdirSync(binDir, { recursive: true });
  const dest = path.join(binDir, exeName(platform));
  const tmp = path.join(binDir, `.aineb-agent.${process.pid}.new`);
  fs.writeFileSync(tmp, bytes, { mode: 0o755 });
  if (platform === 'win32') {
    // Windows lets a running program's file be renamed but not replaced: move a running copy (the service) aside
    // first, then put the new one in its place
    let old = `${dest}.old`;
    if (fs.existsSync(dest)) {
      try { fs.unlinkSync(old); } catch (e) { /* not there, or an older copy still running */ }
      if (fs.existsSync(old)) old = `${dest}.${process.pid}.old`;
      fs.renameSync(dest, old);
    }
    try {
      fs.renameSync(tmp, dest);
    } catch (e) {
      if (fs.existsSync(old)) fs.renameSync(old, dest);
      throw e;
    }
    try { fs.unlinkSync(old); } catch (e) { /* still running: it goes at the next install */ }
    // `aineb-run CMD` is the hard lock (the same program, run as `aineb-agent run CMD`)
    fs.writeFileSync(path.join(binDir, 'aineb-run.cmd'), '@"%~dp0aineb-agent.exe" run %*\r\n');
    return dest;
  }
  fs.renameSync(tmp, dest);
  // `aineb-run CMD` is the hard lock (the same program): namespaces on Linux, Seatbelt on macOS
  const run = path.join(binDir, 'aineb-run');
  try { fs.unlinkSync(run); } catch (e) { /* not there yet */ }
  fs.symlinkSync('aineb-agent', run);
  return dest;
}

async function install(env, version, log) {
  const binDir = env.COSTORAH_BIN_DIR || defaultBinDir(process.platform, env, os.homedir());
  const bin = path.join(binDir, exeName(process.platform));
  const have = fs.existsSync(bin) ? installedVersion(bin) : null;
  if (have && version && !version.startsWith('0.0.0') && have === version) {
    log(`aineb-agent ${have} is already installed in ${binDir}.`);
    return bin;
  }
  const tgt = target(process.platform, process.arch);
  const base = releaseBase(env, version);
  const key = releasePubkey(env);
  log(`Downloading Costorah for ${tgt} from ${base} ...`);
  const manifest = await fetchBytes(`${base}/manifest.json`, MAX_MANIFEST);
  let sig = null;
  if (key) {
    sig = (await fetchBytes(`${base}/manifest.json.sig`, 4096)).toString('utf8');
  } else {
    if (env.COSTORAH_ALLOW_UNSIGNED !== '1') {
      throw new Error('this package has no release key, so it cannot check the download (for a test of your own, COSTORAH_ALLOW_UNSIGNED=1 installs without the check)');
    }
    log('No release key in this package; skipping the signature check because COSTORAH_ALLOW_UNSIGNED=1 (the SHA-256 is still checked).');
  }
  const f = pickFile(manifest, sig, key, tgt, Math.floor(Date.now() / 1000), version);
  const bytes = await fetchBytes(f.url, MAX_BINARY);
  const got = crypto.createHash('sha256').update(bytes).digest('hex');
  if (got !== f.sha256) throw new Error('checksum mismatch; not installing');
  if (key) log('Release signature checked.');
  const dest = placeBinary(binDir, bytes);
  log(`Installed ${dest} (version ${f.version}).`);
  const hint = pathHint(process.platform, env, binDir);
  if (hint) log(hint);
  return dest;
}

/** How to put binDir on the PATH, or null when it is there already. */
function pathHint(platform, env, binDir) {
  const win = platform === 'win32';
  const dirs = (env.PATH || env.Path || '').split(win ? ';' : ':').map((d) => (win ? d.replace(/\\+$/, '').toLowerCase() : d));
  if (dirs.includes(win ? binDir.replace(/\\+$/, '').toLowerCase() : binDir)) return null;
  if (win) {
    return `To type \`aineb-agent\` without its full path, add ${binDir} to your PATH (then open a new terminal), in PowerShell:\n`
      + `  [Environment]::SetEnvironmentVariable('Path', [Environment]::GetEnvironmentVariable('Path', 'User') + ';${binDir}', 'User')`;
  }
  const rc = /zsh$/.test(env.SHELL || '') ? '~/.zshrc' : '~/.bashrc';
  return `To type \`aineb-agent\` without its full path, add ${binDir} to your PATH (then open a new terminal):\n`
    + `  echo 'export PATH="${binDir}:$PATH"' >> ${rc}`;
}

/** What to do with the command line: [installOnly, argsForAgent]. */
function plan(args) {
  if (args[0] === '--install-only') return [true, []];
  if (args[0] === '--help' || args[0] === '-h') return [false, null];
  if (args.length === 0) return [false, ['setup']];
  return [false, args];
}

async function main() {
  const args = process.argv.slice(2);
  const [installOnly, agentArgs] = plan(args);
  if (agentArgs === null) {
    console.log('npx costorah                 install Costorah Personal and start its guided setup');
    console.log('npx costorah setup --yes     the same, taking every default without asking');
    console.log('npx costorah --install-only  install only');
    console.log('npx costorah COMMAND ...     run an aineb-agent command (installs first if needed)');
    return 0;
  }
  const version = require('../package.json').version;
  let bin;
  try {
    bin = await install(process.env, version, (l) => console.log(l));
  } catch (e) {
    console.error(`costorah: ${e.message}`);
    return 1;
  }
  if (installOnly) {
    console.log(`Next: run \`${bin} setup\`.`);
    return 0;
  }
  console.log('');
  const r = spawnSync(bin, agentArgs, { stdio: 'inherit' });
  return r.status == null ? 1 : r.status;
}

module.exports = { target, releaseBase, pickFile, plan, releasePubkey, placeBinary, defaultBinDir, exeName, pathHint };

if (require.main === module) {
  main().then((code) => process.exit(code));
}
