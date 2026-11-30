// SecureVNC Web Access: a SecureVNC viewer (RFB 3.8 after SecureVNC's own
// version message) for HTML5 browsers. The page is
// served only after a web logon; the WebSocket it opens is accepted only
// with that logon's session cookie, so the RFB session itself needs none.
// A "Share session" link serves the same page with the link's token
// instead: then the session is view-only and lasts as long as the shared one.
'use strict';

(function () {
  const viewOnly = document.body.dataset.viewonly === '1';
  const shareToken = document.body.dataset.share || '';
  const watching = shareToken !== '';
  const screenEl = document.getElementById('screen');
  const canvas = document.getElementById('canvas');
  const ctx = canvas.getContext('2d', { alpha: false });
  const statusEl = document.getElementById('status');
  const recordingEl = document.getElementById('recording');
  const scaleButton = document.getElementById('scale');
  const cadButton = document.getElementById('cad');

  const ENC_RAW = 0;
  const ENC_COPYRECT = 1;
  const ENC_HEXTILE = 5;
  const ENC_RICH_CURSOR = -239;
  const ENC_DESKTOP_SIZE = -223;

  let ws = null;
  let fbWidth = 0;
  let fbHeight = 0;
  let frame = null;          // ImageData holding the whole remote screen
  let fit = true;
  let zoom = 1;       // the scale when not fitting the window
  let fitScale = 1;   // the scale fitting the window gives
  let buttonMask = 0;
  const pressedKeys = new Map();  // KeyboardEvent.code -> keysym sent on key down

  // ---------------------------------------------------------------------
  // Reads the RFB byte stream from WebSocket messages.

  class Reader {
    constructor() {
      this.chunks = [];
      this.offset = 0;
      this.length = 0;
      this.wanted = 0;
      this.resume = null;
      this.error = null;
    }
    push(buffer) {
      this.chunks.push(new Uint8Array(buffer));
      this.length += buffer.byteLength;
      this.wake();
    }
    fail(error) {
      this.error = error;
      this.wake();
    }
    wake() {
      if (this.resume && (this.length >= this.wanted || this.error)) {
        const resume = this.resume;
        this.resume = null;
        resume();
      }
    }
    async ensure(n) {
      while (this.length < n) {
        if (this.error) throw this.error;
        this.wanted = n;
        await new Promise((resolve) => { this.resume = resolve; });
      }
    }
    async bytes(n) {
      await this.ensure(n);
      const out = new Uint8Array(n);
      let pos = 0;
      while (pos < n) {
        const chunk = this.chunks[0];
        const take = Math.min(n - pos, chunk.length - this.offset);
        out.set(chunk.subarray(this.offset, this.offset + take), pos);
        pos += take;
        this.offset += take;
        if (this.offset === chunk.length) {
          this.chunks.shift();
          this.offset = 0;
        }
      }
      this.length -= n;
      return out;
    }
    async u8() { return (await this.bytes(1))[0]; }
    async u16() { const b = await this.bytes(2); return (b[0] << 8) | b[1]; }
    async u32() { const b = await this.bytes(4); return ((b[0] << 24) >>> 0) + (b[1] << 16) + (b[2] << 8) + b[3]; }
    async s32() { return (await this.u32()) | 0; }
  }

  const text = (bytes) => new TextDecoder('latin1').decode(bytes);

  function send(bytes) {
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(bytes instanceof Uint8Array ? bytes : Uint8Array.from(bytes));
    }
  }

  function u16(v) { return [(v >> 8) & 0xff, v & 0xff]; }
  function u32(v) { return [(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff]; }

  function setStatus(message) {
    statusEl.textContent = message + (viewOnly ? ' (view only)' : '');
  }

  // The server announces session recording in the desktop name.
  const RECORDING_NOTICE = 'Session recordings enabled';

  // A logon is good for one session: when it ends, for whatever reason, go
  // back to the logon page rather than reconnecting. A shared view ends with
  // the session it shows.
  let ended = false;
  function endSession() {
    if (ended) return;
    ended = true;
    releaseAll();
    setStatus('Disconnected');
    location.replace(watching ? '/share/ended' : '/?ended');
  }

  // ---------------------------------------------------------------------
  // Framebuffer.

  function resizeFrame(width, height) {
    fbWidth = width;
    fbHeight = height;
    canvas.width = width;
    canvas.height = height;
    frame = ctx.createImageData(width, height);
    const data = frame.data;
    for (let i = 3; i < data.length; i += 4) data[i] = 255;
    layout();
  }

  // Pixels arrive as R, G, B, unused (see setPixelFormat()).
  function putPixels(x, y, w, h, pixels) {
    const data = frame.data;
    for (let row = 0; row < h; row++) {
      let src = row * w * 4;
      let dst = ((y + row) * fbWidth + x) * 4;
      for (let col = 0; col < w; col++) {
        data[dst] = pixels[src];
        data[dst + 1] = pixels[src + 1];
        data[dst + 2] = pixels[src + 2];
        data[dst + 3] = 255;
        src += 4;
        dst += 4;
      }
    }
  }

  function fillRect(x, y, w, h, r, g, b) {
    const data = frame.data;
    for (let row = 0; row < h; row++) {
      let dst = ((y + row) * fbWidth + x) * 4;
      for (let col = 0; col < w; col++) {
        data[dst] = r;
        data[dst + 1] = g;
        data[dst + 2] = b;
        data[dst + 3] = 255;
        dst += 4;
      }
    }
  }

  function copyRect(srcX, srcY, x, y, w, h) {
    const data = frame.data;
    const rowBytes = w * 4;
    const temp = new Uint8ClampedArray(rowBytes * h);
    for (let row = 0; row < h; row++) {
      const src = ((srcY + row) * fbWidth + srcX) * 4;
      temp.set(data.subarray(src, src + rowBytes), row * rowBytes);
    }
    for (let row = 0; row < h; row++) {
      data.set(temp.subarray(row * rowBytes, (row + 1) * rowBytes), ((y + row) * fbWidth + x) * 4);
    }
  }

  function inside(x, y, w, h) {
    return x >= 0 && y >= 0 && w >= 0 && h >= 0 && x + w <= fbWidth && y + h <= fbHeight;
  }

  async function readHextile(r, x, y, w, h) {
    let bg = [0, 0, 0];
    let fg = [0, 0, 0];
    for (let ty = y; ty < y + h; ty += 16) {
      const th = Math.min(16, y + h - ty);
      for (let tx = x; tx < x + w; tx += 16) {
        const tw = Math.min(16, x + w - tx);
        const sub = await r.u8();
        if (sub & 1) {
          putPixels(tx, ty, tw, th, await r.bytes(tw * th * 4));
          continue;
        }
        if (sub & 2) { const c = await r.bytes(4); bg = [c[0], c[1], c[2]]; }
        fillRect(tx, ty, tw, th, bg[0], bg[1], bg[2]);
        if (sub & 4) { const c = await r.bytes(4); fg = [c[0], c[1], c[2]]; }
        if (sub & 8) {
          const count = await r.u8();
          const coloured = (sub & 16) !== 0;
          const size = coloured ? 6 : 2;
          const rects = await r.bytes(count * size);
          for (let i = 0; i < count; i++) {
            const p = i * size;
            let color = fg;
            if (coloured) color = [rects[p], rects[p + 1], rects[p + 2]];
            const xy = rects[p + size - 2];
            const wh = rects[p + size - 1];
            const sx = xy >> 4;
            const sy = xy & 15;
            const sw = (wh >> 4) + 1;
            const sh = (wh & 15) + 1;
            if (sx + sw <= tw && sy + sh <= th) {
              fillRect(tx + sx, ty + sy, sw, sh, color[0], color[1], color[2]);
            }
          }
        }
      }
    }
  }

  async function readCursor(r, hotX, hotY, w, h) {
    const pixels = await r.bytes(w * h * 4);
    const mask = await r.bytes(Math.floor((w + 7) / 8) * h);
    if (w === 0 || h === 0) {
      // Keep a pointer to aim with even when the server has none.
      screenEl.style.cursor = 'default';
      return;
    }
    const shape = document.createElement('canvas');
    shape.width = w;
    shape.height = h;
    const shapeCtx = shape.getContext('2d');
    const image = shapeCtx.createImageData(w, h);
    const rowMask = Math.floor((w + 7) / 8);
    for (let y = 0; y < h; y++) {
      for (let x = 0; x < w; x++) {
        const i = (y * w + x) * 4;
        const visible = (mask[y * rowMask + (x >> 3)] >> (7 - (x & 7))) & 1;
        image.data[i] = pixels[i];
        image.data[i + 1] = pixels[i + 1];
        image.data[i + 2] = pixels[i + 2];
        image.data[i + 3] = visible ? 255 : 0;
      }
    }
    shapeCtx.putImageData(image, 0, 0);
    screenEl.style.cursor = 'url(' + shape.toDataURL() + ') ' + hotX + ' ' + hotY + ', default';
  }

  // ---------------------------------------------------------------------
  // Protocol.

  const SECUREVNC_VERSION = 'SecureVNC 1\n';  // 12 bytes, like RFB's
  const SEC_TIGHT = 16;
  const TUNNEL_NONE = 0;

  // Tight capability list: code, vendor, name (16 bytes each); returns the codes.
  async function readCaps(r, count) {
    if (count > 1000) throw new Error('The server sent an invalid capability list');
    const codes = [];
    for (let i = 0; i < count; i++) {
      codes.push(await r.u32());
      await r.bytes(12);
    }
    return codes;
  }

  // Updates are asked for this area only (one monitor of several), or for
  // the whole screen (null).
  let updateArea = null;

  function requestUpdate(incremental) {
    let x = 0, y = 0, w = fbWidth, h = fbHeight;
    const a = updateArea;
    if (a) {
      // Clipped to the screen; the whole screen if nothing is left (it shrank).
      const ax = Math.max(0, a.x), ay = Math.max(0, a.y);
      const aw = Math.min(fbWidth, a.x + a.w) - ax, ah = Math.min(fbHeight, a.y + a.h) - ay;
      if (aw > 0 && ah > 0) { x = ax; y = ay; w = aw; h = ah; }
    }
    send([3, incremental ? 1 : 0, ...u16(x), ...u16(y), ...u16(w), ...u16(h)]);
  }

  function setPixelFormat() {
    // 32 bits per pixel, depth 24, little endian, true colour, red at bit 0:
    // the bytes are R, G, B, unused, as canvas pixels expect.
    send([0, 0, 0, 0, 32, 24, 0, 1, ...u16(255), ...u16(255), ...u16(255), 0, 8, 16, 0, 0, 0]);
  }

  function setEncodings() {
    const encodings = [ENC_HEXTILE, ENC_COPYRECT, ENC_RAW, ENC_DESKTOP_SIZE, ENC_RICH_CURSOR];
    const message = [2, 0, ...u16(encodings.length)];
    for (const e of encodings) message.push(...u32(e >>> 0));
    send(message);
  }

  async function readFramebufferUpdate(r) {
    await r.bytes(1);
    const count = await r.u16();
    let resized = false;
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    for (let i = 0; i < count; i++) {
      const x = await r.u16();
      const y = await r.u16();
      const w = await r.u16();
      const h = await r.u16();
      const encoding = await r.s32();
      if (encoding === ENC_DESKTOP_SIZE) {
        resizeFrame(w, h);
        resized = true;
        continue;
      }
      if (encoding === ENC_RICH_CURSOR) {
        await readCursor(r, x, y, w, h);
        continue;
      }
      if (!inside(x, y, w, h)) throw new Error('The server sent a rectangle outside the screen');
      if (encoding === ENC_RAW) {
        putPixels(x, y, w, h, await r.bytes(w * h * 4));
      } else if (encoding === ENC_COPYRECT) {
        const srcX = await r.u16();
        const srcY = await r.u16();
        if (!inside(srcX, srcY, w, h)) throw new Error('Invalid copy from outside the screen');
        copyRect(srcX, srcY, x, y, w, h);
      } else if (encoding === ENC_HEXTILE) {
        await readHextile(r, x, y, w, h);
      } else {
        throw new Error('Unsupported encoding ' + encoding);
      }
      minX = Math.min(minX, x); minY = Math.min(minY, y);
      maxX = Math.max(maxX, x + w); maxY = Math.max(maxY, y + h);
    }
    if (maxX > minX && maxY > minY) {
      ctx.putImageData(frame, 0, 0, minX, minY, maxX - minX, maxY - minY);
    }
    return resized;
  }

  async function session(r) {
    // SecureVNC's own version message (not RFB's), echoed back.
    const version = text(await r.bytes(12));
    if (version !== SECUREVNC_VERSION) throw new Error('The server did not answer as a SecureVNC server');
    send(new TextEncoder().encode(SECUREVNC_VERSION));

    const typeCount = await r.u8();
    if (typeCount === 0) throw new Error(text(await r.bytes(await r.u32())));
    const types = await r.bytes(typeCount);
    // Tight security lets the server announce its extensions (file
    // transfer); the WebSocket is already encrypted and logged on, so it asks
    // for no tunnel and no authentication.
    const tight = types.includes(SEC_TIGHT);
    if (tight) {
      send([SEC_TIGHT]);
      const tunnels = await readCaps(r, await r.u32());
      if (!tunnels.includes(TUNNEL_NONE)) throw new Error('The server did not accept the web session');
      send(u32(TUNNEL_NONE));
      const auths = await readCaps(r, await r.u32());
      if (auths.length !== 0) throw new Error('The server asked the web session to log on again');
    } else {
      if (!types.includes(1)) throw new Error('The server did not accept the web session');
      send([1]);
    }
    if (await r.u32() !== 0) throw new Error(text(await r.bytes(await r.u32())));

    send([1]);  // ClientInit: share the desktop with other viewers
    const width = await r.u16();
    const height = await r.u16();
    await r.bytes(16);
    const name = text(await r.bytes(await r.u32()));
    document.title = name + ' - SecureVNC Web Access';
    recordingEl.classList.toggle('hidden', !name.includes(RECORDING_NOTICE));
    if (tight) {
      const serverMessages = await r.u16();
      const clientMessages = await r.u16();
      const encodings = await r.u16();
      await r.bytes(2);
      const offered = await readCaps(r, serverMessages);
      const accepted = await readCaps(r, clientMessages);
      await readCaps(r, encodings);
      // Monitor layout (server 1.4.8 and later): the monitor buttons.
      monitorsAvailable = offered.includes(MONITOR_LIST) && accepted.includes(MONITORS_REQUEST);
      // The server lists the file transfer messages only when it allows
      // file transfer for this session (never for view-only ones).
      enableFileTransfer([FT_FILE_LIST_REQUEST, FT_UPLOAD_START_REQUEST, FT_DOWNLOAD_START_REQUEST]
        .every((code) => accepted.includes(code)));
    }
    resizeFrame(width, height);
    setPixelFormat();
    setEncodings();
    requestUpdate(false);
    if (monitorsAvailable) send(u32(MONITORS_REQUEST));
    setStatus('Connected to ' + name);
    if (!watching) shareButton.classList.remove('hidden');
    screenEl.focus();

    for (;;) {
      const type = await r.u8();
      if (type === 0) {
        const resized = await readFramebufferUpdate(r);
        requestUpdate(!resized);
        // The monitors may have changed with the screen size.
        if (resized && monitorsAvailable) send(u32(MONITORS_REQUEST));
      } else if (type === 1) {
        await r.bytes(3);
        await r.bytes((await r.u16()) * 6);
      } else if (type === 2) {
        // Bell: nothing to do.
      } else if (type === 3) {
        await r.bytes(3);
        await r.bytes(await r.u32());  // Remote clipboard text, not used.
      } else if (type === 0xfc) {
        const code = ((await r.u8()) << 16) | ((await r.u8()) << 8) | (await r.u8());
        if ((code & 0xffff00) === FT_CODE_GROUP) {
          await readFileTransferReply(r, (0xfc000000 | code) >>> 0);
          continue;
        }
        if (((0xfc000000 | code) >>> 0) === MONITOR_LIST) {
          await readMonitorList(r);
          continue;
        }
        if (code !== SHARE_SESSION_CODE) throw new Error('Unknown message 0xfc' + code.toString(16) + ' from the server');
        const status = await r.u8();
        const port = await r.u16();
        const length = await r.u32();
        if (length > 1024) throw new Error('The server sent an invalid share reply');
        onShareReply(status, port, new TextDecoder('utf-8').decode(await r.bytes(length)));
      } else {
        throw new Error('Unknown message ' + type + ' from the server');
      }
    }
  }

  function connect() {
    setStatus('Connecting…');
    const reader = new Reader();
    const query = watching ? '?share=' + encodeURIComponent(shareToken) : '';
    ws = new WebSocket('wss://' + location.host + '/websocket' + query);
    ws.binaryType = 'arraybuffer';
    ws.onmessage = (event) => reader.push(event.data);
    ws.onclose = () => {
      reader.fail(new Error('The connection was closed'));
      endSession();
    };
    ws.onerror = () => reader.fail(new Error('The connection failed'));
    ws.onopen = () => {
      session(reader).catch(() => {
        try { ws.close(); } catch (e) { /* already closed */ }
        endSession();
      });
    };
  }

  // ---------------------------------------------------------------------
  // Share session: the server gives a link that lets anyone watch this
  // session, view-only and without a logon, until it ends or sharing stops.

  const SHARE_SESSION_CODE = 0x000400;  // 0xFC000400 both ways
  const SHARE_STOP = 0;
  const SHARE_START = 1;
  const SHARE_STARTED = 0;
  const SHARE_STOPPED = 1;

  const shareButton = document.getElementById('share');
  const shareDialog = document.getElementById('share-dialog');
  const shareText = document.getElementById('share-text');
  const shareLinkRow = document.getElementById('share-link-row');
  const shareLink = document.getElementById('share-link');
  const shareCopy = document.getElementById('share-copy');
  const shareStop = document.getElementById('share-stop');

  function sendShareRequest(action) {
    send([0xfc, 0x00, 0x04, 0x00, action]);
  }

  function showShareDialog(message, link) {
    shareText.textContent = message;
    shareLink.value = link;
    shareLinkRow.classList.toggle('hidden', !link);
    shareStop.classList.toggle('hidden', !link);
    shareCopy.textContent = 'Copy';
    if (!shareDialog.open) shareDialog.showModal();
    if (link) shareLink.select();
  }

  function onShareReply(status, port, text) {
    if (status === SHARE_STARTED) {
      if (!/^[0-9a-f]{64}$/.test(text)) throw new Error('The server sent an invalid share link');
      const link = 'https://' + location.hostname + (port === 443 ? '' : ':' + port) + '/share/' + text;
      showShareDialog('This link works once: the first person to open it watches this session in a web browser, ' +
                      'view-only and without logging on. Send it to one person only; press Share session again ' +
                      'for a link for someone else. An unused link expires after the time set on the server. ' +
                      'Stop sharing revokes unused links and disconnects everyone watching.', link);
    } else if (status === SHARE_STOPPED) {
      showShareDialog('Sharing has stopped: unused links no longer work and their viewers were disconnected.', '');
    } else {
      showShareDialog(text || 'The session could not be shared.', '');
    }
  }

  shareButton.addEventListener('click', () => sendShareRequest(SHARE_START));
  shareStop.addEventListener('click', () => sendShareRequest(SHARE_STOP));
  shareCopy.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(shareLink.value);
      shareCopy.textContent = 'Copied';
    } catch (e) {
      shareLink.select();
      shareCopy.textContent = 'Press Ctrl+C';
    }
  });
  document.getElementById('share-close').addEventListener('click', () => shareDialog.close());
  shareDialog.addEventListener('close', () => screenEl.focus());
  if (watching) document.getElementById('logout').classList.add('hidden');

  // ---------------------------------------------------------------------
  // File transfer: the SecureVNC file transfer messages, one file at a time.
  // Paths are like "/C:/Users/name"; "/" lists the drives. The server does
  // the access checks (and, as a service, reads and writes files as the
  // user logged on to the computer shown).

  const FT_CODE_GROUP = 0x000100;  // 0xFC0001xx
  const FT_FILE_LIST_REQUEST = 0xfc000102;
  const FT_FILE_LIST_REPLY = 0xfc000103;
  const FT_UPLOAD_START_REQUEST = 0xfc000106;
  const FT_UPLOAD_START_REPLY = 0xfc000107;
  const FT_UPLOAD_DATA_REQUEST = 0xfc000108;
  const FT_UPLOAD_DATA_REPLY = 0xfc000109;
  const FT_UPLOAD_END_REQUEST = 0xfc00010a;
  const FT_UPLOAD_END_REPLY = 0xfc00010b;
  const FT_DOWNLOAD_START_REQUEST = 0xfc00010c;
  const FT_DOWNLOAD_START_REPLY = 0xfc00010d;
  const FT_DOWNLOAD_DATA_REQUEST = 0xfc00010e;
  const FT_DOWNLOAD_DATA_REPLY = 0xfc00010f;
  const FT_DOWNLOAD_END_REPLY = 0xfc000110;
  const FT_REMOVE_REQUEST = 0xfc000113;
  const FT_REMOVE_REPLY = 0xfc000114;
  const FT_FAILED_REPLY = 0xfc000119;
  const FT_FLAG_FOLDER = 1;
  const FT_UPLOAD_OVERWRITE = 1;
  const FT_CHUNK_SIZE = 64 * 1024;
  const FT_MAX_LIST_SIZE = 64 * 1024 * 1024;

  const filesButton = document.getElementById('files');
  const filesDialog = document.getElementById('files-dialog');
  const filesUp = document.getElementById('files-up');
  const filesLocation = document.getElementById('files-location');
  const filesList = document.getElementById('files-list');
  const filesProgressRow = document.getElementById('files-progress-row');
  const filesProgress = document.getElementById('files-progress');
  const filesProgressText = document.getElementById('files-progress-text');
  const filesStatus = document.getElementById('files-status');
  const filesInput = document.getElementById('files-input');
  const filesUpload = document.getElementById('files-upload');
  const filesDownload = document.getElementById('files-download');
  const filesCancel = document.getElementById('files-cancel');

  let ftPending = null;     // { resolve, reject } of the one request in flight
  let ftPath = '/';
  let ftEntries = [];
  let ftSelected = null;    // entry chosen for download
  let ftBusy = false;       // a transfer is running
  let ftCancelled = false;

  function enableFileTransfer(allowed) {
    filesButton.disabled = !allowed;
    filesButton.title = allowed ? 'Upload or download a file'
                                : 'File transfer is not allowed by the server';
  }

  const utf8 = (s) => new TextEncoder().encode(s);
  function ftString(s) { const b = utf8(s); return [...u32(b.length), ...b]; }
  function ftU64(v) { return [...u32(Math.floor(v / 0x100000000)), ...u32(v >>> 0)]; }
  async function readU64(r) { const hi = await r.u32(); const lo = await r.u32(); return hi * 0x100000000 + lo; }
  async function readFtString(r) {
    const length = await r.u32();
    if (length > 65536) throw new Error('The server sent an invalid file name');
    // Drive names come with a terminating NUL.
    return new TextDecoder('utf-8').decode(await r.bytes(length)).replace(/\0+$/, '');
  }

  // Sends one request and waits for its reply ({ code, ... }); a
  // LAST_REQUEST_FAILED reply rejects with the server's message.
  function ftRequest(bytes) {
    return new Promise((resolve, reject) => {
      ftPending = { resolve, reject };
      send(bytes instanceof Uint8Array ? bytes : Uint8Array.from(bytes));
    });
  }

  async function readFileTransferReply(r, code) {
    let reply = { code };
    if (code === FT_FILE_LIST_REPLY) {
      const level = await r.u8();
      const compressed = await r.u32();
      const size = await r.u32();
      if (level !== 0 || compressed !== size || size > FT_MAX_LIST_SIZE) {
        throw new Error('The server sent an invalid file list');
      }
      const list = new Reader();
      list.push((await r.bytes(size)).buffer);
      const entries = [];
      const count = await list.u32();
      for (let i = 0; i < count; i++) {
        const fileSize = await readU64(list);
        const modified = await readU64(list);
        const flags = await list.u16();
        entries.push({ name: await readFtString(list), size: fileSize, modified,
                       folder: (flags & FT_FLAG_FOLDER) !== 0 });
      }
      reply.entries = entries;
    } else if (code === FT_DOWNLOAD_DATA_REPLY) {
      const level = await r.u8();
      const compressed = await r.u32();
      const size = await r.u32();
      if (level !== 0 || compressed !== size || size > FT_CHUNK_SIZE) {
        throw new Error('The server sent invalid file data');
      }
      reply.data = await r.bytes(size);
    } else if (code === FT_DOWNLOAD_END_REPLY) {
      await r.u8();
      reply.modified = await readU64(r);
    } else if (code === FT_FAILED_REPLY) {
      reply.message = await readFtString(r);
    } else if (![FT_UPLOAD_START_REPLY, FT_UPLOAD_DATA_REPLY, FT_UPLOAD_END_REPLY,
                 FT_DOWNLOAD_START_REPLY, FT_REMOVE_REPLY].includes(code)) {
      throw new Error('Unknown file transfer message 0x' + code.toString(16) + ' from the server');
    }
    const pending = ftPending;
    ftPending = null;
    if (!pending) return;
    if (code === FT_FAILED_REPLY) pending.reject(new Error(reply.message || 'The server refused the request'));
    else pending.resolve(reply);
  }

  function ftJoin(folder, name) { return (folder === '/' ? '' : folder) + '/' + name; }
  function ftParent(path) { const i = path.lastIndexOf('/'); return i <= 0 ? '/' : path.substring(0, i); }

  function formatSize(bytes) {
    if (bytes < 1024) return bytes + ' B';
    const units = ['KB', 'MB', 'GB', 'TB'];
    let value = bytes / 1024;
    let unit = 0;
    while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit++; }
    return value.toFixed(value < 10 ? 1 : 0) + ' ' + units[unit];
  }

  function setFilesStatus(message, isError) {
    filesStatus.textContent = message;
    filesStatus.classList.toggle('error', !!isError);
  }

  function updateFileButtons() {
    filesUp.disabled = ftBusy || ftPath === '/';
    // Files cannot be written to "/", which only lists the drives.
    filesUpload.disabled = ftBusy || ftPath === '/';
    filesDownload.disabled = ftBusy || !ftSelected;
    filesCancel.classList.toggle('hidden', !ftBusy);
    filesList.classList.toggle('busy', ftBusy);
  }

  function renderList() {
    filesList.textContent = '';
    ftSelected = null;
    const sorted = ftEntries.slice().sort((a, b) =>
      (b.folder - a.folder) || a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
    for (const entry of sorted) {
      const item = document.createElement('li');
      item.setAttribute('role', 'option');
      item.setAttribute('aria-selected', 'false');
      item.className = entry.folder ? 'folder' : 'file';
      const name = document.createElement('span');
      name.className = 'name';
      name.textContent = entry.folder ? entry.name + '/' : entry.name;
      const size = document.createElement('span');
      size.className = 'size';
      size.textContent = entry.folder ? '' : formatSize(entry.size);
      item.append(name, size);
      item.addEventListener('click', () => {
        if (ftBusy) return;
        if (entry.folder) {
          openFolder(ftJoin(ftPath, entry.name));
          return;
        }
        for (const other of filesList.children) other.setAttribute('aria-selected', 'false');
        item.setAttribute('aria-selected', 'true');
        ftSelected = entry;
        updateFileButtons();
      });
      item.addEventListener('dblclick', () => { if (!entry.folder && !ftBusy) downloadSelected(); });
      filesList.appendChild(item);
    }
    updateFileButtons();
  }

  // keepStatus: leave the result of the transfer that just ended on show.
  async function openFolder(path, keepStatus) {
    try {
      const reply = await ftRequest([...u32(FT_FILE_LIST_REQUEST), 0, ...ftString(path)]);
      ftPath = path;
      ftEntries = reply.entries;
      filesLocation.textContent = path === '/' ? 'Computer' : path.substring(1).replace(/\//g, '\\');
      if (!keepStatus) setFilesStatus(ftEntries.length ? '' : 'This folder is empty.');
      renderList();
    } catch (e) {
      setFilesStatus('Cannot open ' + path + ': ' + e.message, true);
    }
  }

  function startTransfer(label) {
    ftBusy = true;
    ftCancelled = false;
    filesProgress.value = 0;
    filesProgressText.textContent = label;
    filesProgressRow.classList.remove('hidden');
    setFilesStatus('');
    updateFileButtons();
  }

  function showProgress(done, total, label) {
    filesProgress.value = total ? done / total : 1;
    filesProgressText.textContent = label + ' ' + formatSize(done) + ' of ' + formatSize(total);
  }

  function endTransfer() {
    ftBusy = false;
    filesProgressRow.classList.add('hidden');
    updateFileButtons();
  }

  async function uploadFile(file) {
    const target = ftJoin(ftPath, file.name);
    const existing = ftEntries.find((e) => e.name.toLowerCase() === file.name.toLowerCase());
    if (existing && existing.folder) {
      setFilesStatus('A folder named ' + file.name + ' is already here.', true);
      return;
    }
    if (existing && !window.confirm(file.name + ' already exists in this folder. Replace it?')) return;
    startTransfer('Uploading ' + file.name + ':');
    let started = false;
    try {
      await ftRequest([...u32(FT_UPLOAD_START_REQUEST), ...ftString(target), FT_UPLOAD_OVERWRITE, ...ftU64(0)]);
      started = true;
      let offset = 0;
      while (offset < file.size) {
        if (ftCancelled) throw new Error('Cancelled');
        const chunk = new Uint8Array(await file.slice(offset, offset + FT_CHUNK_SIZE).arrayBuffer());
        const message = new Uint8Array(13 + chunk.length);
        message.set([...u32(FT_UPLOAD_DATA_REQUEST), 0, ...u32(chunk.length), ...u32(chunk.length)]);
        message.set(chunk, 13);
        await ftRequest(message);
        offset += chunk.length;
        showProgress(offset, file.size, 'Uploading ' + file.name + ':');
      }
      await ftRequest([...u32(FT_UPLOAD_END_REQUEST), 0, 0, ...ftU64(file.lastModified || Date.now())]);
      setFilesStatus('Uploaded ' + file.name + ' (' + formatSize(file.size) + ').');
    } catch (e) {
      if (started) {
        // Leave no partial file behind.
        try {
          await ftRequest([...u32(FT_UPLOAD_END_REQUEST), 0, 0, ...ftU64(Date.now())]);
          await ftRequest([...u32(FT_REMOVE_REQUEST), ...ftString(target)]);
        } catch (cleanup) { /* reported below */ }
      }
      setFilesStatus(ftCancelled ? 'Upload cancelled.' : 'Upload failed: ' + e.message, !ftCancelled);
    } finally {
      endTransfer();
      openFolder(ftPath, true);
    }
  }

  async function downloadSelected() {
    const entry = ftSelected;
    if (!entry) return;
    startTransfer('Downloading ' + entry.name + ':');
    try {
      await ftRequest([...u32(FT_DOWNLOAD_START_REQUEST), ...ftString(ftJoin(ftPath, entry.name)), ...ftU64(0)]);
      const parts = [];
      let received = 0;
      for (;;) {
        // A cancel waits for the chunk in flight, then reads no more.
        if (ftCancelled) throw new Error('Cancelled');
        const reply = await ftRequest([...u32(FT_DOWNLOAD_DATA_REQUEST), 0, ...u32(FT_CHUNK_SIZE)]);
        if (reply.code === FT_DOWNLOAD_END_REPLY) break;
        parts.push(reply.data);
        received += reply.data.length;
        showProgress(received, Math.max(entry.size, received), 'Downloading ' + entry.name + ':');
      }
      const url = URL.createObjectURL(new Blob(parts, { type: 'application/octet-stream' }));
      const link = document.createElement('a');
      link.href = url;
      link.download = entry.name;
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 60000);
      setFilesStatus('Downloaded ' + entry.name + ' (' + formatSize(received) + ').');
    } catch (e) {
      setFilesStatus(ftCancelled ? 'Download cancelled.' : 'Download failed: ' + e.message, !ftCancelled);
    } finally {
      endTransfer();
    }
  }

  filesButton.addEventListener('click', () => {
    if (filesButton.disabled) return;
    if (!filesDialog.open) filesDialog.showModal();
    if (!ftBusy) openFolder(ftPath);
  });
  filesUp.addEventListener('click', () => openFolder(ftParent(ftPath)));
  filesUpload.addEventListener('click', () => { filesInput.value = ''; filesInput.click(); });
  // The picker allows one file (no "multiple", no folders).
  filesInput.addEventListener('change', () => {
    if (filesInput.files.length === 1) uploadFile(filesInput.files[0]);
  });
  filesDownload.addEventListener('click', downloadSelected);
  filesCancel.addEventListener('click', () => { ftCancelled = true; });
  document.getElementById('files-close').addEventListener('click', () => filesDialog.close());
  filesDialog.addEventListener('cancel', (e) => { if (ftBusy) e.preventDefault(); });
  filesDialog.addEventListener('close', () => screenEl.focus());

  // ---------------------------------------------------------------------
  // Monitors: with more than one, "All monitors" and one button per monitor.
  // One chosen shows only that monitor and asks for its updates only.

  const MONITORS_REQUEST = 0xfc000600;
  const MONITOR_LIST = 0xfc000600;
  const MONITOR_PRIMARY = 1;
  const monitorsEl = document.getElementById('monitors');
  let monitorsAvailable = false;
  let monitors = [];      // [{x, y, w, h, primary}]
  let monitorIndex = -1;  // -1: all monitors
  let updateAreaKey = ''; // the area updates are asked for ('' = whole screen)

  async function readMonitorList(r) {
    const count = await r.u16();
    if (count > 16) throw new Error('The server sent an invalid monitor list');
    const list = [];
    for (let i = 0; i < count; i++) {
      const x = await r.u16();
      const y = await r.u16();
      const w = await r.u16();
      const h = await r.u16();
      const flags = await r.u8();
      list.push({ x, y, w, h, primary: (flags & MONITOR_PRIMARY) !== 0 });
    }
    // Keep the chosen monitor if it is still there (same place and size).
    const chosen = monitorIndex >= 0 ? monitors[monitorIndex] : null;
    monitors = list;
    monitorIndex = chosen ? list.findIndex((m) => m.x === chosen.x && m.y === chosen.y && m.w === chosen.w && m.h === chosen.h) : -1;
    renderMonitorButtons();
    showMonitor(monitorIndex);
  }

  function monitorButton(label, title, index) {
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = label;
    button.title = title;
    button.setAttribute('aria-pressed', String(index === monitorIndex));
    button.addEventListener('click', () => { showMonitor(index); screenEl.focus(); });
    return button;
  }

  function renderMonitorButtons() {
    monitorsEl.replaceChildren();
    // One monitor: nothing to choose.
    monitorsEl.classList.toggle('hidden', monitors.length < 2);
    if (monitors.length < 2) return;
    monitorsEl.append(monitorButton('All monitors', 'Show all monitors of the remote computer', -1));
    monitors.forEach((m, i) => {
      monitorsEl.append(monitorButton(String(i + 1),
        'Show monitor ' + (i + 1) + ' only (' + m.w + ' × ' + m.h + (m.primary ? ', main display' : '') + ')', i));
    });
  }

  function showMonitor(index) {
    monitorIndex = index >= 0 && index < monitors.length ? index : -1;
    for (const [i, button] of [...monitorsEl.children].entries()) {
      button.setAttribute('aria-pressed', String(i - 1 === monitorIndex));
    }
    // A new area is sent in full; the same one again needs nothing.
    const area = monitorIndex >= 0 ? monitors[monitorIndex] : null;
    const key = area ? [area.x, area.y, area.w, area.h].join(',') : '';
    if (key !== updateAreaKey) {
      updateAreaKey = key;
      updateArea = area ? { x: area.x, y: area.y, w: area.w, h: area.h } : null;
      if (fbWidth) requestUpdate(false);
    }
    layout();
  }

  // ---------------------------------------------------------------------
  // Layout.

  // Zoom steps for the - and + buttons; between them, the fitted scale.
  const ZOOM_STEPS = [0.25, 0.33, 0.5, 0.67, 0.75, 0.8, 0.9, 1, 1.1, 1.25, 1.5, 1.75, 2, 2.5, 3, 4];
  const zoomOutButton = document.getElementById('zoom-out');
  const zoomInButton = document.getElementById('zoom-in');
  const zoomLevelButton = document.getElementById('zoom-level');

  function layout() {
    screenEl.classList.toggle('fit', fit);
    // Pixels stay sharp at 100% and above; smaller is smoothed.
    screenEl.classList.toggle('actual', !fit && zoom >= 1);
    scaleButton.textContent = fit ? 'Actual size' : 'Fit to window';
    if (!fbWidth) return;
    // The part shown: one monitor (within the screen) or all of it.
    let area = { x: 0, y: 0, w: fbWidth, h: fbHeight };
    const m = monitorIndex >= 0 ? monitors[monitorIndex] : null;
    if (m && m.x < fbWidth && m.y < fbHeight) {
      area = { x: m.x, y: m.y, w: Math.min(m.w, fbWidth - m.x), h: Math.min(m.h, fbHeight - m.y) };
    }
    fitScale = Math.min(screenEl.clientWidth / area.w, screenEl.clientHeight / area.h) || 1;
    const scale = fit ? fitScale : zoom;
    zoomLevelButton.textContent = Math.round(scale * 100) + '%';
    zoomOutButton.disabled = scale <= ZOOM_STEPS[0] + 0.001;
    zoomInButton.disabled = scale >= ZOOM_STEPS[ZOOM_STEPS.length - 1] - 0.001;
    const view = canvas.parentElement;
    view.style.width = Math.max(1, Math.floor(area.w * scale)) + 'px';
    view.style.height = Math.max(1, Math.floor(area.h * scale)) + 'px';
    canvas.style.width = Math.max(1, Math.floor(fbWidth * scale)) + 'px';
    canvas.style.height = Math.max(1, Math.floor(fbHeight * scale)) + 'px';
    canvas.style.marginLeft = -Math.floor(area.x * scale) + 'px';
    canvas.style.marginTop = -Math.floor(area.y * scale) + 'px';
  }

  window.addEventListener('resize', layout);
  scaleButton.addEventListener('click', () => {
    // Fitted: go to actual size. Otherwise (actual size or zoomed): fit.
    if (fit) zoom = 1;
    fit = !fit;
    layout();
    screenEl.focus();
  });
  function zoomBy(direction) {
    const current = fit ? fitScale : zoom;
    const next = direction > 0
      ? ZOOM_STEPS.find((s) => s > current + 0.001)
      : [...ZOOM_STEPS].reverse().find((s) => s < current - 0.001);
    if (next === undefined) return;
    fit = false;
    zoom = next;
    layout();
    screenEl.focus();
  }
  zoomOutButton.addEventListener('click', () => zoomBy(-1));
  zoomInButton.addEventListener('click', () => zoomBy(1));
  zoomLevelButton.addEventListener('click', () => { fit = false; zoom = 1; layout(); screenEl.focus(); });
  document.getElementById('fullscreen').addEventListener('click', () => {
    if (document.fullscreenElement) document.exitFullscreen();
    else document.documentElement.requestFullscreen();
  });

  // ---------------------------------------------------------------------
  // Input.

  const KEYSYMS = {
    Backspace: 0xff08, Tab: 0xff09, Enter: 0xff0d, NumpadEnter: 0xff8d, Escape: 0xff1b,
    Insert: 0xff63, Delete: 0xffff, Home: 0xff50, End: 0xff57, PageUp: 0xff55, PageDown: 0xff56,
    ArrowLeft: 0xff51, ArrowUp: 0xff52, ArrowRight: 0xff53, ArrowDown: 0xff54,
    ShiftLeft: 0xffe1, ShiftRight: 0xffe2, ControlLeft: 0xffe3, ControlRight: 0xffe4,
    AltLeft: 0xffe9, AltRight: 0xffea, MetaLeft: 0xffeb, MetaRight: 0xffec,
    CapsLock: 0xffe5, NumLock: 0xff7f, ScrollLock: 0xff14, Pause: 0xff13,
    PrintScreen: 0xff61, ContextMenu: 0xff67,
  };
  for (let i = 1; i <= 12; i++) KEYSYMS['F' + i] = 0xffbd + i;

  function keysymFor(event) {
    if (KEYSYMS[event.code] !== undefined) return KEYSYMS[event.code];
    if (KEYSYMS[event.key] !== undefined) return KEYSYMS[event.key];
    if ([...event.key].length === 1) {
      const cp = event.key.codePointAt(0);
      return cp < 0x100 ? cp : 0x01000000 + cp;
    }
    return null;
  }

  function sendKey(keysym, down) {
    send([4, down ? 1 : 0, 0, 0, ...u32(keysym)]);
  }

  // A modifier pressed while the page did not have the focus (Alt+Tab back,
  // Ctrl+click into the page) gives no key event of its own: bring the
  // remote side in line with what the event says is held.
  const MODIFIERS = [
    ['shiftKey', 'ShiftLeft', 'ShiftRight'],
    ['ctrlKey', 'ControlLeft', 'ControlRight'],
    ['altKey', 'AltLeft', 'AltRight'],
    ['metaKey', 'MetaLeft', 'MetaRight'],
  ];

  function syncModifiers(event) {
    for (const [flag, left, right] of MODIFIERS) {
      const held = pressedKeys.has(left) || pressedKeys.has(right);
      if (event[flag] && !held) {
        pressedKeys.set(left, KEYSYMS[left]);
        sendKey(KEYSYMS[left], true);
      } else if (!event[flag] && held) {
        for (const code of [left, right]) {
          if (pressedKeys.has(code)) {
            sendKey(pressedKeys.get(code), false);
            pressedKeys.delete(code);
          }
        }
      }
    }
  }

  function releaseAll() {
    for (const keysym of pressedKeys.values()) sendKey(keysym, false);
    pressedKeys.clear();
    if (buttonMask) {
      buttonMask = 0;
      send([5, 0, 0, 0, 0, 0]);
    }
  }

  function pointerPosition(event) {
    const rect = canvas.getBoundingClientRect();
    const x = Math.floor((event.clientX - rect.left) * fbWidth / rect.width);
    const y = Math.floor((event.clientY - rect.top) * fbHeight / rect.height);
    return [Math.max(0, Math.min(fbWidth - 1, x)), Math.max(0, Math.min(fbHeight - 1, y))];
  }

  function sendPointer(event, mask) {
    const [x, y] = pointerPosition(event);
    send([5, mask, ...u16(x), ...u16(y)]);
  }

  // Browser buttons (left 1, right 2, middle 4) to RFB (left 1, middle 2, right 4).
  function rfbButtons(buttons) {
    return (buttons & 1) | ((buttons & 4) ? 2 : 0) | ((buttons & 2) ? 4 : 0);
  }

  if (viewOnly) {
    cadButton.disabled = true;
  } else {
    canvas.addEventListener('pointermove', (e) => sendPointer(e, buttonMask));
    canvas.addEventListener('pointerdown', (e) => {
      screenEl.focus();
      canvas.setPointerCapture(e.pointerId);
      buttonMask = rfbButtons(e.buttons);
      sendPointer(e, buttonMask);
      e.preventDefault();
    });
    canvas.addEventListener('pointerup', (e) => {
      buttonMask = rfbButtons(e.buttons);
      sendPointer(e, buttonMask);
      e.preventDefault();
    });
    canvas.addEventListener('wheel', (e) => {
      const bit = e.deltaY < 0 ? 8 : e.deltaY > 0 ? 16 : 0;
      if (bit) {
        sendPointer(e, buttonMask | bit);
        sendPointer(e, buttonMask);
      }
      e.preventDefault();
    }, { passive: false });
    canvas.addEventListener('contextmenu', (e) => e.preventDefault());

    screenEl.addEventListener('keydown', (e) => {
      const keysym = keysymFor(e);
      if (keysym === null) return;
      if (!MODIFIERS.some((m) => m[1] === e.code || m[2] === e.code)) syncModifiers(e);
      pressedKeys.set(e.code, keysym);
      sendKey(keysym, true);
      e.preventDefault();
    });
    screenEl.addEventListener('keyup', (e) => {
      const keysym = pressedKeys.has(e.code) ? pressedKeys.get(e.code) : keysymFor(e);
      pressedKeys.delete(e.code);
      if (keysym === null) return;
      sendKey(keysym, false);
      e.preventDefault();
    });
    screenEl.addEventListener('blur', releaseAll);

    cadButton.addEventListener('click', () => {
      const keys = [KEYSYMS.ControlLeft, KEYSYMS.AltLeft, KEYSYMS.Delete];
      for (const k of keys) sendKey(k, true);
      for (const k of keys.reverse()) sendKey(k, false);
      screenEl.focus();
    });
  }

  connect();
})();
