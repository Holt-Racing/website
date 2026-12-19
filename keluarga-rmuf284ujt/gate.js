/*
 * Password gate for an encrypted static site.
 *
 * Files in this folder:
 *   p.json    public parameters: format version, PBKDF2 salt and iterations
 *   m.bin     12-byte IV + AES-256-GCM ciphertext of the manifest (JSON)
 *   b/*.bin   AES-256-GCM ciphertext of each file; its IV is in the manifest
 *
 * Every ciphertext is authenticated together with its own path in this folder
 * ("m.bin" or "b/<name>.bin"), so files cannot be swapped for one another.
 *
 * After unlocking, the app's entry HTML is decrypted and written into this
 * document with document.open/write/close, so its scripts and styles run in
 * order, as on a normal page load. window.SITE gives the app every other file.
 */
(function () {
  'use strict';

  var FORMAT = 1;
  var ROOT = new URL('./', location.href);
  var SCOPE = ROOT.pathname;
  var DB_NAME = 'site-gate';
  var DB_STORE = 'keys';
  var SIGNED_OUT_FLAG = 'site-gate:signed-out:' + SCOPE;
  var STORAGE_TIMEOUT_MS = 3000;
  var MANIFEST_FILE = 'm.bin';
  var PARAMS_FILE = 'p.json';
  var BLOB_DIR = 'b/';
  var encoder = new TextEncoder();

  var TEXT = {
    checking: ['Memeriksa kata sandi\u2026', 'Checking password\u2026'],
    opening: ['Membuka\u2026', 'Opening\u2026'],
    empty: ['Masukkan kata sandi.', 'Enter the password.'],
    wrong: ['Kata sandi salah.', 'Wrong password.'],
    network: [
      'Tidak dapat memuat. Periksa koneksi internet, lalu coba lagi.',
      'Could not load. Check the internet connection and try again.'
    ],
    broken: ['Halaman ini tidak dapat dibuka saat ini.', 'This page cannot be opened right now.'],
    unsupported: [
      'Browser ini tidak dapat membuka halaman ini. Buka tautan di Safari atau Chrome.',
      'This browser cannot open this page. Open the link in Safari or Chrome.'
    ],
    signedOut: ['Anda sudah keluar di perangkat ini.', 'You have signed out on this device.']
  };

  // State shared by the gate and window.SITE.
  var state = {
    key: null,
    files: null,
    blobs: new Map(),
    urls: new Map(),
    params: null,
    paramsPromise: null,
    busy: false,
    siteDefined: false
  };

  var ui = {};

  /* ---------------------------------------------------------------- utils */

  function fail(kind, message) {
    var error = new Error(message || kind);
    error.kind = kind;
    return error;
  }

  function delay(ms) {
    return new Promise(function (resolve) {
      setTimeout(resolve, ms);
    });
  }

  function withTimeout(promise, ms) {
    return new Promise(function (resolve, reject) {
      var timer = setTimeout(function () {
        reject(new Error('timed out'));
      }, ms);
      promise.then(
        function (value) {
          clearTimeout(timer);
          resolve(value);
        },
        function (error) {
          clearTimeout(timer);
          reject(error);
        }
      );
    });
  }

  function base64ToBytes(text) {
    var binary = atob(text);
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
  }

  function hex(buffer) {
    var bytes = new Uint8Array(buffer);
    var out = '';
    for (var i = 0; i < bytes.length; i++) out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    return out;
  }

  function normalisePassword(value) {
    var text = String(value || '');
    if (text.normalize) text = text.normalize('NFC');
    return text.trim();
  }

  function session(action, value) {
    try {
      if (action === 'get') return sessionStorage.getItem(SIGNED_OUT_FLAG);
      if (action === 'set') sessionStorage.setItem(SIGNED_OUT_FLAG, value);
      if (action === 'clear') sessionStorage.removeItem(SIGNED_OUT_FLAG);
    } catch (error) {
      /* storage unavailable: nothing to remember */
    }
    return null;
  }

  /* -------------------------------------------------------------- network */

  async function fetchBytes(relativePath, fresh) {
    var url = new URL(relativePath, ROOT).href;
    var lastError = null;
    for (var attempt = 0; attempt < 3; attempt++) {
      if (attempt) await delay(400 * attempt);
      var response;
      try {
        response = await fetch(url, {
          cache: fresh ? 'no-cache' : 'default',
          credentials: 'same-origin'
        });
      } catch (error) {
        lastError = fail('network', String(error && error.message));
        continue;
      }
      if (response.ok) {
        try {
          return await response.arrayBuffer();
        } catch (error) {
          lastError = fail('network', String(error && error.message));
          continue;
        }
      }
      var retry = response.status >= 500 || response.status === 408 || response.status === 429;
      lastError = fail(retry ? 'network' : 'broken', 'HTTP ' + response.status + ' for ' + relativePath);
      if (!retry) break;
    }
    throw lastError;
  }

  function getParams() {
    if (!state.paramsPromise) {
      state.paramsPromise = fetchBytes(PARAMS_FILE, true)
        .then(function (buffer) {
          var params;
          try {
            params = JSON.parse(new TextDecoder().decode(buffer));
          } catch (error) {
            throw fail('broken', 'unreadable ' + PARAMS_FILE);
          }
          if (
            !params ||
            params.v !== FORMAT ||
            typeof params.salt !== 'string' ||
            typeof params.iter !== 'number' ||
            params.iter < 100000
          ) {
            throw fail('broken', 'unsupported ' + PARAMS_FILE);
          }
          state.params = params;
          return params;
        })
        .catch(function (error) {
          state.paramsPromise = null;
          throw error;
        });
    }
    return state.paramsPromise;
  }

  /* --------------------------------------------------------------- crypto */

  async function deriveKey(password, params) {
    var material = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, [
      'deriveKey'
    ]);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: base64ToBytes(params.salt), iterations: params.iter, hash: 'SHA-256' },
      material,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
  }

  async function openManifest(key) {
    var buffer = await fetchBytes(MANIFEST_FILE, true);
    if (buffer.byteLength < 12 + 16) throw fail('broken', 'short ' + MANIFEST_FILE);
    var plain;
    try {
      plain = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: buffer.slice(0, 12), additionalData: encoder.encode(MANIFEST_FILE) },
        key,
        buffer.slice(12)
      );
    } catch (error) {
      // AES-GCM authentication failed: the key, and so the password, is wrong.
      throw fail('wrong', 'wrong password');
    }
    var manifest;
    try {
      manifest = JSON.parse(new TextDecoder().decode(plain));
    } catch (error) {
      throw fail('broken', 'unreadable manifest');
    }
    if (!manifest || manifest.v !== FORMAT || !manifest.files || typeof manifest.entry !== 'string') {
      throw fail('broken', 'unsupported manifest');
    }
    return manifest;
  }

  /* ---------------------------------------------------------- key storage */

  function storage(mode, operation) {
    return withTimeout(
      new Promise(function (resolve, reject) {
        var request;
        try {
          request = indexedDB.open(DB_NAME, 1);
        } catch (error) {
          reject(error);
          return;
        }
        request.onupgradeneeded = function () {
          request.result.createObjectStore(DB_STORE);
        };
        request.onblocked = function () {
          reject(new Error('storage blocked'));
        };
        request.onerror = function () {
          reject(request.error || new Error('storage error'));
        };
        request.onsuccess = function () {
          var db = request.result;
          var result;
          try {
            var transaction = db.transaction(DB_STORE, mode);
            var step = operation(transaction.objectStore(DB_STORE));
            step.onsuccess = function () {
              result = step.result;
            };
            transaction.oncomplete = function () {
              db.close();
              resolve(result);
            };
            transaction.onerror = transaction.onabort = function () {
              db.close();
              reject(transaction.error || new Error('storage aborted'));
            };
          } catch (error) {
            db.close();
            reject(error);
          }
        };
      }),
      STORAGE_TIMEOUT_MS
    );
  }

  function readKey() {
    return storage('readonly', function (store) {
      return store.get(SCOPE);
    });
  }

  function rememberKey(key, params) {
    // A non-extractable CryptoKey: scripts can use it here but never read it out.
    return storage('readwrite', function (store) {
      return store.put({ key: key, salt: params.salt, iter: params.iter, saved: Date.now() }, SCOPE);
    });
  }

  async function forgetKey() {
    try {
      await storage('readwrite', function (store) {
        return store.delete(SCOPE);
      });
    } catch (error) {
      try {
        indexedDB.deleteDatabase(DB_NAME);
      } catch (ignored) {
        /* nothing else to try */
      }
    }
  }

  /* ----------------------------------------------------------- window.SITE */

  function resolvePath(path) {
    var text = String(path == null ? '' : path)
      .split('#')[0]
      .split('?')[0]
      .replace(/\\/g, '/');
    var parts = [];
    text.split('/').forEach(function (part) {
      if (!part || part === '.') return;
      if (part === '..') parts.pop();
      else parts.push(part);
    });
    var relative = parts.join('/');
    return relative.normalize ? relative.normalize('NFC') : relative;
  }

  function lookup(path) {
    if (!state.files) throw new Error('SITE: locked');
    var relative = resolvePath(path);
    var own = Object.prototype.hasOwnProperty;
    if (own.call(state.files, relative)) return { path: relative, file: state.files[relative] };
    if (relative.indexOf('%') !== -1) {
      try {
        var decoded = decodeURIComponent(relative);
        if (own.call(state.files, decoded)) return { path: decoded, file: state.files[decoded] };
      } catch (ignored) {
        /* not percent-encoded after all */
      }
    }
    throw new Error('SITE: file not found: ' + relative);
  }

  function siteBlob(path) {
    var entry;
    try {
      entry = lookup(path);
    } catch (error) {
      return Promise.reject(error);
    }
    var cached = state.blobs.get(entry.path);
    if (cached) return cached;
    var file = entry.file;
    var blobPath = BLOB_DIR + file.b + '.bin';
    var promise = (async function () {
      var cipher = await fetchBytes(blobPath, false);
      var plain;
      try {
        plain = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: base64ToBytes(file.iv), additionalData: encoder.encode(blobPath) },
          state.key,
          cipher
        );
      } catch (error) {
        throw new Error('SITE: could not decrypt ' + entry.path);
      }
      if (plain.byteLength !== file.s) throw new Error('SITE: wrong size for ' + entry.path);
      if (file.h && hex(await crypto.subtle.digest('SHA-256', plain)) !== file.h) {
        throw new Error('SITE: checksum mismatch for ' + entry.path);
      }
      return new Blob([plain], { type: file.t || 'application/octet-stream' });
    })();
    state.blobs.set(entry.path, promise);
    promise.catch(function () {
      state.blobs.delete(entry.path);
    });
    return promise;
  }

  function siteUrl(path) {
    var relative;
    try {
      relative = lookup(path).path;
    } catch (error) {
      return Promise.reject(error);
    }
    var cached = state.urls.get(relative);
    if (cached) return cached;
    var promise = siteBlob(relative).then(function (blob) {
      return URL.createObjectURL(blob);
    });
    state.urls.set(relative, promise);
    promise.catch(function () {
      state.urls.delete(relative);
    });
    return promise;
  }

  function siteText(path) {
    return siteBlob(path).then(function (blob) {
      return new Response(blob).text();
    });
  }

  function siteJson(path) {
    return siteText(path).then(JSON.parse);
  }

  async function siteDownload(path, filename) {
    var relative = lookup(path).path;
    var url = await siteUrl(relative);
    var name = filename || relative.split('/').pop();
    var link = document.createElement('a');
    if ('download' in link) {
      link.href = url;
      link.download = name;
      link.rel = 'noopener';
      link.style.display = 'none';
      (document.body || document.documentElement).appendChild(link);
      link.click();
      setTimeout(function () {
        if (link.parentNode) link.parentNode.removeChild(link);
      }, 1000);
    } else {
      // Very old browsers without the download attribute: show the file instead.
      var opened = window.open(url, '_blank');
      if (!opened) location.assign(url);
    }
    return url;
  }

  async function siteLogout() {
    session('set', '1');
    await forgetKey();
    state.urls.forEach(function (promise) {
      promise.then(
        function (url) {
          URL.revokeObjectURL(url);
        },
        function () {}
      );
    });
    state.key = null;
    state.files = null;
    location.reload();
  }

  function siteList() {
    return state.files ? Object.keys(state.files).sort() : [];
  }

  function defineSite() {
    if (state.siteDefined) return;
    var api = Object.freeze({
      mode: 'encrypted',
      blob: siteBlob,
      url: siteUrl,
      json: siteJson,
      text: siteText,
      download: siteDownload,
      logout: siteLogout,
      list: siteList
    });
    Object.defineProperty(window, 'SITE', {
      value: api,
      enumerable: true,
      configurable: false,
      writable: false
    });
    state.siteDefined = true;
  }

  /* ------------------------------------------------------------ injection */

  function withReferrerPolicy(html) {
    // Keep the unlisted address out of Referer headers sent by the app's links.
    if (/<meta[^>]+name\s*=\s*["']?referrer/i.test(html)) return html;
    var tag = '<meta name="referrer" content="no-referrer">';
    var head = /<head(\s[^>]*)?>/i.exec(html);
    if (head) return html.slice(0, head.index + head[0].length) + tag + html.slice(head.index + head[0].length);
    var doctype = /<!doctype[^>]*>/i.exec(html);
    if (doctype) {
      var end = doctype.index + doctype[0].length;
      return html.slice(0, end) + tag + html.slice(end);
    }
    return tag + html;
  }

  function scrollToFragment() {
    var fragment = location.hash.slice(1);
    if (!fragment) return;
    var id = fragment;
    try {
      id = decodeURIComponent(fragment);
    } catch (ignored) {
      /* keep the raw fragment */
    }
    setTimeout(function () {
      var target = document.getElementById(id);
      if (target && !(window.pageYOffset || document.documentElement.scrollTop)) target.scrollIntoView();
    }, 0);
  }

  function inject(html) {
    // document.open keeps the Window, so window.SITE stays defined; the parser
    // runs the app's inline scripts in order and fires DOMContentLoaded.
    document.open();
    document.write(withReferrerPolicy(html));
    document.close();
    scrollToFragment();
  }

  async function launch(key, manifest) {
    state.key = key;
    state.files = manifest.files;
    state.blobs.clear();
    state.urls.clear();
    defineSite();
    var html = await siteText(manifest.entry);
    inject(html);
  }

  /* -------------------------------------------------------------- gate UI */

  function setBilingual(element, pair) {
    element.textContent = '';
    if (!pair) return;
    var id = document.createElement('span');
    id.lang = 'id';
    id.textContent = pair[0];
    var en = document.createElement('span');
    en.lang = 'en';
    en.className = 'en';
    en.textContent = pair[1];
    element.appendChild(id);
    element.appendChild(document.createTextNode(' '));
    element.appendChild(en);
  }

  function setStatus(pair) {
    setBilingual(ui.status, pair);
    ui.status.classList.remove('is-error');
    ui.progress.hidden = !pair;
  }

  function showError(pair) {
    setBilingual(ui.error, pair);
    ui.password.setAttribute('aria-invalid', pair ? 'true' : 'false');
  }

  function setBusy(busy) {
    state.busy = busy;
    ui.submit.setAttribute('aria-disabled', busy ? 'true' : 'false');
    ui.password.readOnly = busy;
  }

  function showForm(pair) {
    setStatus(null);
    ui.form.hidden = false;
    ui.help.hidden = false;
    if (pair) setBilingual(ui.status, pair);
    try {
      ui.password.focus();
    } catch (ignored) {
      /* focus is best effort */
    }
  }

  function errorText(error) {
    if (error && error.kind === 'wrong') return TEXT.wrong;
    if (error && error.kind === 'network') return TEXT.network;
    return TEXT.broken;
  }

  async function onSubmit(event) {
    event.preventDefault();
    if (state.busy) return;
    var password = normalisePassword(ui.password.value);
    if (!password) {
      showError(TEXT.empty);
      ui.password.focus();
      return;
    }
    showError(null);
    setBusy(true);
    setStatus(TEXT.checking);
    try {
      var params = await getParams();
      var key = await deriveKey(password, params);
      var manifest = await openManifest(key);
      if (ui.remember.checked) {
        try {
          await rememberKey(key, params);
        } catch (error) {
          /* this browser cannot keep the key: ask again next time */
        }
      } else {
        await forgetKey();
      }
      session('clear');
      setStatus(TEXT.opening);
      await launch(key, manifest);
    } catch (error) {
      if (!ui.form.isConnected) throw error; // the app had already replaced the gate
      setBusy(false);
      setStatus(null);
      showError(errorText(error));
      if (error && error.kind === 'wrong') ui.password.select();
      ui.password.focus();
      if (!error || error.kind !== 'wrong') console.error(error);
    }
  }

  async function autoUnlock() {
    if (session('get')) {
      await forgetKey();
      showForm(TEXT.signedOut);
      return;
    }
    var record = null;
    try {
      record = await readKey();
    } catch (error) {
      record = null;
    }
    if (!record || !record.key) {
      showForm();
      return;
    }
    setStatus(TEXT.opening);
    try {
      var params = await getParams();
      if (record.salt !== params.salt || record.iter !== params.iter) {
        // The site was re-encrypted with a new password.
        await forgetKey();
        showForm();
        return;
      }
      var manifest = await openManifest(record.key);
      await launch(record.key, manifest);
    } catch (error) {
      if (error && error.kind === 'wrong') {
        await forgetKey();
        showForm();
        return;
      }
      console.error(error);
      showForm();
      showError(errorText(error));
    }
  }

  function isLocalHost(hostname) {
    return hostname === 'localhost' || hostname === '[::1]' || /^127\./.test(hostname);
  }

  function start() {
    ui.form = document.getElementById('form');
    ui.password = document.getElementById('pw');
    ui.show = document.getElementById('show');
    ui.remember = document.getElementById('remember');
    ui.submit = document.getElementById('open');
    ui.error = document.getElementById('error');
    ui.status = document.getElementById('status');
    ui.progress = document.getElementById('progress');
    ui.help = document.getElementById('help');

    var capable = !!(window.crypto && window.crypto.subtle && window.TextEncoder && window.fetch);
    if (!capable || window.isSecureContext === false) {
      if (location.protocol === 'http:' && !isLocalHost(location.hostname)) {
        location.replace('https://' + location.host + location.pathname + location.search + location.hash);
        return;
      }
      ui.status.classList.add('is-error');
      setBilingual(ui.status, TEXT.unsupported);
      return;
    }

    ui.form.addEventListener('submit', onSubmit);
    ui.show.addEventListener('change', function () {
      ui.password.type = ui.show.checked ? 'text' : 'password';
    });
    getParams().catch(function () {
      /* reported when the password is submitted */
    });
    autoUnlock();
  }

  start();
})();
