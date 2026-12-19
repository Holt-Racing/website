# Password-protected static app

`encrypt.py` publishes a private static web app from this public repository.
Only ciphertext and a generic password page are written, so nothing readable
about the app is ever committed. The leading underscore keeps Jekyll from
publishing this folder; the encrypted output folder is what gets served.

## Encrypt or update the app

From the repository root (Python 3.9+ and the `cryptography` package:
`python3 -m pip install cryptography`):

```sh
python3 _tools/family-book/encrypt.py \
  --src /path/outside/the/repo/app \
  --out <unlisted-folder> \
  --password-file /path/outside/the/repo/password.txt
```

Then `git add <unlisted-folder>` and commit. Keep the plaintext app and the
password file outside the repository; the tool refuses paths inside it.

Each run:

- keeps the salt when the password is unchanged, so devices that remembered
  the key keep working;
- leaves the blob of every unchanged file exactly as it was, writes blobs only
  for new or changed files and deletes blobs nothing refers to, so git sees
  only real changes (a run with no changes touches no file);
- copies the password page from `gate/` into the output;
- finishes with a leak check and exits with status 1 if it fails. Do not commit
  until it passes.

Options: `--exclude GLOB` (repeatable) leaves files out; files and folders whose
names start with a dot are always left out. `--entry` names the app's HTML file
(default `index.html`). `--check-only` runs the leak check alone, and `--needle
TEXT` adds strings it must not find.

## Change the password

1. Write the new password on the single line of the password file. Leading and
   trailing spaces are ignored, here and on the page. Use a long random
   password: the ciphertext is public and can be attacked offline.
2. Run the same command. Every file is re-encrypted under a new salt and new
   blob names, and the old blobs are deleted.
3. Commit. Devices that remembered the old key ask for the new password.

Git history keeps the old ciphertext. Anyone who knows the old password and
has a copy of the history can still read the old version. A new password
protects what is committed from then on, not what was committed before.

## Output

| File | Content |
| --- | --- |
| `index.html`, `gate.css`, `gate.js`, `fonts/` | the password page, copied from `gate/` (Courier Prime, SIL OFL 1.1) |
| `p.json` | public parameters: format version, KDF, iteration count, salt |
| `m.bin` | 12-byte IV followed by the encrypted manifest |
| `b/<random>.bin` | one encrypted blob per distinct file |

PBKDF2-HMAC-SHA256 with 600,000 iterations and a 16-byte random salt derives
an AES-256-GCM key. Every encryption uses a fresh random 12-byte IV, and each
ciphertext is authenticated together with its own path (`m.bin` or
`b/<name>.bin`), so files cannot be swapped. The manifest maps each source path
to its blob name, IV, MIME type, size and SHA-256.

The leak check fails if the output holds any file other than those above, if a
gate file differs from its template, if `m.bin` or any blob fails to decrypt
with the password, or if any output file contains a word (six letters or more)
or a run of seven or more digits from the app's text files, a source file name,
sampled bytes of a binary file, or the password.

## What the app must do

The app is one self-contained `index.html` (inline CSS and JavaScript; linking a
web-font stylesheet is fine) plus any other files, which it loads only through
`window.SITE`. Its own relative URLs (`<img src="photo.jpg">`, CSS `url()`)
do not work, because no file is on the server under its own name.

```js
SITE.mode                      // 'encrypted'
SITE.blob(path)                // Promise<Blob>, decrypted, with the right MIME type
SITE.url(path)                 // Promise<string>: an object URL, one per path
SITE.json(path)                // Promise<any>
SITE.text(path)                // Promise<string>
SITE.download(path, filename)  // saves a decrypted file, e.g. a PDF
SITE.logout()                  // forgets the key on this device, shows the password page
SITE.list()                    // array of every path
```

If the app ships a font file identical to one in `gate/fonts/`, load that one
by plain URL (`fonts/<name>.ttf` resolves to the password page's public copy)
and leave it out with `--exclude`. Otherwise the leak check finds the app's
font bytes in the public copy and fails. The family book does this for Courier
Prime regular and bold:

```sh
python3 _tools/family-book/encrypt.py --src … --out … --password-file … \
  --exclude 'fonts/CourierPrime-Regular.ttf' --exclude 'fonts/CourierPrime-Bold.ttf'
```

Paths are relative to the app folder, for example `media/photo.jpg`. Call
`SITE.download` from a click handler. Where a browser ignores programmatic
downloads (some in-app browsers), render an ordinary link instead:
`a.href = await SITE.url(path); a.download = name;`.

To preview the plaintext app over a local web server, put this before the
app's other scripts. It does nothing once the password page has defined
`SITE`.

```html
<script>
if (!window.SITE) {
  window.SITE = (function () {
    function get(p) {
      return fetch(p).then(function (r) {
        if (!r.ok) throw new Error(p + ': HTTP ' + r.status);
        return r;
      });
    }
    return {
      mode: 'plain',
      blob: function (p) { return get(p).then(function (r) { return r.blob(); }); },
      url: function (p) { return Promise.resolve(p); },
      json: function (p) { return get(p).then(function (r) { return r.json(); }); },
      text: function (p) { return get(p).then(function (r) { return r.text(); }); },
      download: function (p, name) {
        var a = document.createElement('a');
        a.href = p; a.download = name || '';
        document.body.appendChild(a); a.click(); a.remove();
        return Promise.resolve(p);
      },
      logout: function () {},
      list: function () { return []; }
    };
  })();
}
</script>
```

## How the page opens

The password page derives the key with WebCrypto and decrypts `m.bin`; a
failed GCM check means a wrong password. With "remember" ticked, the key is
kept in IndexedDB as a non-extractable `CryptoKey`; if the browser cannot store
it, the page asks each time. The page then decrypts the app's HTML and writes
it into the same document with `document.open/write/close`. The window stays
the same, so `window.SITE` remains defined, the app's scripts run in order,
`DOMContentLoaded` fires and hash links work. The page also adds
`<meta name="referrer" content="no-referrer">` when the app has none. No
service worker is involved, because the in-app browsers that open links from
chat apps on iOS often have none.

WebCrypto needs HTTPS; an `http:` visit is redirected to `https:`. Safari may
clear a site's stored data after seven days without a visit, after which the
password is asked again.

## What stays public

The folder name, the password page, the number of files, their approximate
sizes, and when they changed (from git history). The repository is public, so
the folder name is unlisted, not secret; the password is the protection. Never
link the folder from the site or list it in a sitemap.

## Shared additions

Relatives add people, notes and photos through a small Cloudflare Worker that
stores them encrypted. Its code and how to deploy it are in
[`worker/`](worker/README.md).
