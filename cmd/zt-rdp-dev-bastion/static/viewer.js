(() => {
  const MSG = {
    HELLO: 0x01, SERVER_INFO: 0x02, STREAM_CONFIG: 0x03, REQ_KF: 0x04,
    DISPLAY_LIST: 0x05, SEND_SAS: 0x06, PING: 0x07, PONG: 0x08,
    ERROR: 0x09, STATS: 0x0A,
    VIDEO_CONFIG: 0x10, VIDEO_FRAME: 0x11,
    MOUSE_MOVE: 0x20, MOUSE_BUTTON: 0x21, MOUSE_WHEEL: 0x22,
    KEY_EVENT: 0x23, RELEASE_ALL: 0x24,
    CLIPBOARD_SET: 0x30,
  };
  const FLAG_KEYFRAME = 1;

  const $ = (id) => document.getElementById(id);
  const canvas = $('screen');
  const ctx = canvas.getContext('2d');
  const serverSelect = $('serverSelect');
  const displaySelect = $('displaySelect');
  const codecSelect = $('codecSelect');
  const fpsSelect = $('fpsSelect');
  const matchRes = $('matchRes');
  const connectBtn = $('connectBtn');
  const disconnectBtn = $('disconnectBtn');
  const sasBtn = $('sasBtn');
  const clipBtn = $('clipBtn');
  const fullBtn = $('fullBtn');
  const statusEl = $('status');
  const hudEl = $('hud');

  const enc = new TextEncoder();
  const dec = new TextDecoder();

  let ws = null;
  let decoder = null;
  let waitingForKeyframe = true;
  let pingTimer = null;
  let lastRttMs = 0;
  let lastStats = null;

  function packFrame(type, payloadBytes) {
    const p = payloadBytes || new Uint8Array(0);
    const buf = new Uint8Array(5 + p.byteLength);
    const dv = new DataView(buf.buffer);
    dv.setUint32(0, p.byteLength, false);
    buf[4] = type;
    buf.set(p, 5);
    return buf;
  }

  function sendJSON(type, obj) {
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    ws.send(packFrame(type, enc.encode(JSON.stringify(obj))));
  }

  function sendRaw(type, bytes) {
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    ws.send(packFrame(type, bytes));
  }

  function normCoords(ev) {
    const r = canvas.getBoundingClientRect();
    const x = Math.max(0, Math.min(1, (ev.clientX - r.left) / Math.max(1, r.width)));
    const y = Math.max(0, Math.min(1, (ev.clientY - r.top) / Math.max(1, r.height)));
    return [Math.round(x * 65535), Math.round(y * 65535)];
  }

  function updateDisplays(displays, activeId) {
    displaySelect.innerHTML = '';
    for (const d of displays || []) {
      const opt = document.createElement('option');
      opt.value = d.id;
      opt.textContent = `${d.name || d.id} (${d.width}x${d.height})`;
      if (d.id === activeId) opt.selected = true;
      displaySelect.appendChild(opt);
    }
    displaySelect.disabled = !displays || displays.length === 0;
  }

  function updateHud() {
    if (!lastStats) {
      hudEl.textContent = `rtt=${lastRttMs}ms`;
      return;
    }
    hudEl.textContent = `${lastStats.codec} ${lastStats.width}x${lastStats.height} ${lastStats.fps}fps enc=${lastStats.encode_ms}ms rtt=${lastRttMs}ms ${lastStats.desktop || ''}`;
  }

  function configureDecoder(payload) {
    if (payload.byteLength < 7) return;
    const dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
    const width = dv.getUint16(1, false);
    const height = dv.getUint16(3, false);
    const csLen = payload[6];
    if (csLen > 64 || payload.byteLength < 7 + csLen) return;
    const codecString = dec.decode(payload.subarray(7, 7 + csLen));
    canvas.width = width || 1280;
    canvas.height = height || 720;
    waitingForKeyframe = true;

    if (!('VideoDecoder' in window)) {
      statusEl.textContent = 'WebCodecs VideoDecoder not supported in this browser';
      return;
    }
    if (decoder) {
      try { decoder.close(); } catch {}
    }
    decoder = new VideoDecoder({
      output: (frame) => {
        ctx.drawImage(frame, 0, 0, canvas.width, canvas.height);
        frame.close();
      },
      error: (err) => {
        console.warn('VideoDecoder error:', err);
        sendRaw(MSG.REQ_KF);
      },
    });
    decoder.configure({
      codec: codecString,
      codedWidth: width,
      codedHeight: height,
      hardwareAcceleration: 'prefer-hardware',
      optimizeForLatency: true,
    });
  }

  function handleVideoFrame(payload) {
    if (!decoder || decoder.state !== 'configured' || payload.byteLength < 9) return;
    const dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
    const flags = payload[0];
    const isKey = (flags & FLAG_KEYFRAME) !== 0;
    if (waitingForKeyframe) {
      if (!isKey) {
        sendRaw(MSG.REQ_KF);
        return;
      }
      waitingForKeyframe = false;
    }
    const tsUs = Number(dv.getBigUint64(1, false));
    const data = payload.subarray(9);
    try {
      decoder.decode(new EncodedVideoChunk({
        type: isKey ? 'key' : 'delta',
        timestamp: tsUs,
        data,
      }));
    } catch {
      waitingForKeyframe = true;
      sendRaw(MSG.REQ_KF);
    }
  }

  function safeParseJSON(bytes) {
    try {
      return JSON.parse(dec.decode(bytes));
    } catch {
      return null;
    }
  }

  function onMessage(ev) {
    const buf = new Uint8Array(ev.data);
    if (buf.byteLength < 5) return;
    const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const len = dv.getUint32(0, false);
    if (5 + len > buf.byteLength) return;
    const type = buf[4];
    const payload = buf.subarray(5, 5 + len);

    switch (type) {
      case MSG.SERVER_INFO: {
        const info = safeParseJSON(payload);
        if (!info) break;
        updateDisplays(info.displays, info.active_display_id);
        statusEl.textContent = `Connected: ${info.hostname} (${info.os})`;
        break;
      }
      case MSG.DISPLAY_LIST: {
        const dl = safeParseJSON(payload);
        if (!dl) break;
        updateDisplays(dl.displays, dl.active_display_id);
        break;
      }
      case MSG.VIDEO_CONFIG:
        configureDecoder(payload);
        break;
      case MSG.VIDEO_FRAME:
        handleVideoFrame(payload);
        break;
      case MSG.PONG: {
        if (payload.byteLength !== 8) break;
        const pdv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
        const sent = Number(pdv.getBigUint64(0, false));
        lastRttMs = Math.max(0, Date.now() - sent);
        updateHud();
        break;
      }
      case MSG.STATS: {
        const stats = safeParseJSON(payload);
        if (!stats) break;
        lastStats = stats;
        updateHud();
        break;
      }
      case MSG.CLIPBOARD_SET: {
        const text = dec.decode(payload);
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).catch(() => {});
        }
        break;
      }
      case MSG.ERROR: {
        const err = safeParseJSON(payload);
        statusEl.textContent = `Error: ${(err && (err.message || err.code)) || 'unknown'}`;
        break;
      }
    }
  }

  async function refreshServers() {
    const res = await fetch('/api/servers');
    const data = await res.json();
    serverSelect.innerHTML = '';
    for (const s of data.servers || []) {
      const opt = document.createElement('option');
      opt.value = s.id;
      opt.textContent = `${s.name} (${s.connection_mode})`;
      serverSelect.appendChild(opt);
    }
  }

  function disconnect() {
    if (pingTimer) { clearInterval(pingTimer); pingTimer = null; }
    if (decoder) { try { decoder.close(); } catch {} decoder = null; }
    if (ws) { try { ws.close(); } catch {} ws = null; }
    connectBtn.disabled = false;
    disconnectBtn.disabled = true;
    sasBtn.disabled = true;
    clipBtn.disabled = true;
    displaySelect.disabled = true;
    statusEl.textContent = 'Disconnected';
  }

  function connect() {
    const id = serverSelect.value;
    if (!id) return;
    const proto = location.protocol === 'https:' ? 'wss' : 'ws';
    ws = new WebSocket(`${proto}://${location.host}/ws/rdp/${encodeURIComponent(id)}`);
    ws.binaryType = 'arraybuffer';
    ws.onopen = () => {
      connectBtn.disabled = true;
      disconnectBtn.disabled = false;
      sasBtn.disabled = false;
      clipBtn.disabled = false;
      statusEl.textContent = 'Negotiating...';
      sendJSON(MSG.HELLO, {
        client_version: '0.1.0',
        preferred_codecs: [codecSelect.value, codecSelect.value === 'h265' ? 'h264' : 'h265'],
        fps: Number(fpsSelect.value),
        max_bitrate_mbps: 20,
        match_resolution: matchRes.checked,
        width: Math.round(window.innerWidth * (window.devicePixelRatio || 1)),
        height: Math.round(window.innerHeight * (window.devicePixelRatio || 1)),
      });
      pingTimer = setInterval(() => {
        const b = new Uint8Array(8);
        new DataView(b.buffer).setBigUint64(0, BigInt(Date.now()), false);
        sendRaw(MSG.PING, b);
      }, 2000);
      canvas.focus();
    };
    ws.onmessage = onMessage;
    ws.onclose = disconnect;
    ws.onerror = () => { statusEl.textContent = 'WebSocket error'; };
  }

  canvas.addEventListener('pointermove', (ev) => {
    const [x, y] = normCoords(ev);
    const b = new Uint8Array(4);
    const dv = new DataView(b.buffer);
    dv.setUint16(0, x, false);
    dv.setUint16(2, y, false);
    sendRaw(MSG.MOUSE_MOVE, b);
  });
  canvas.addEventListener('pointerdown', (ev) => {
    canvas.focus();
    const [x, y] = normCoords(ev);
    const b = new Uint8Array(6);
    const dv = new DataView(b.buffer);
    b[0] = ev.button;
    b[1] = 1;
    dv.setUint16(2, x, false);
    dv.setUint16(4, y, false);
    sendRaw(MSG.MOUSE_BUTTON, b);
  });
  canvas.addEventListener('pointerup', (ev) => {
    const [x, y] = normCoords(ev);
    const b = new Uint8Array(6);
    const dv = new DataView(b.buffer);
    b[0] = ev.button;
    b[1] = 0;
    dv.setUint16(2, x, false);
    dv.setUint16(4, y, false);
    sendRaw(MSG.MOUSE_BUTTON, b);
  });
  canvas.addEventListener('contextmenu', (ev) => ev.preventDefault());
  function normalizeWheelDelta(delta, mode) {
    if (delta === 0) return 0;
    if (mode === 1) return Math.max(-1200, Math.min(1200, Math.round(delta * 40)));
    if (mode === 2) return Math.max(-1200, Math.min(1200, Math.round(delta * 120)));
    // Normalize pixel wheel events toward Windows WHEEL_DELTA (120 per notch).
    const scaled = Math.round((delta / 100) * 120);
    return Math.max(-1200, Math.min(1200, scaled === 0 ? Math.sign(delta) * 120 : scaled));
  }
  canvas.addEventListener('wheel', (ev) => {
    ev.preventDefault();
    const [x, y] = normCoords(ev);
    const b = new Uint8Array(8);
    const dv = new DataView(b.buffer);
    dv.setInt16(0, normalizeWheelDelta(ev.deltaX, ev.deltaMode), false);
    dv.setInt16(2, normalizeWheelDelta(-ev.deltaY, ev.deltaMode), false);
    dv.setUint16(4, x, false);
    dv.setUint16(6, y, false);
    sendRaw(MSG.MOUSE_WHEEL, b);
  }, { passive: false });

  function sendKey(down, code) {
    if (!code) return;
    const cb = enc.encode(code);
    if (cb.byteLength > 64) return;
    const b = new Uint8Array(2 + cb.byteLength);
    b[0] = down ? 1 : 0;
    b[1] = cb.byteLength;
    b.set(cb, 2);
    sendRaw(MSG.KEY_EVENT, b);
  }
  canvas.addEventListener('keydown', (ev) => { ev.preventDefault(); sendKey(true, ev.code); });
  canvas.addEventListener('keyup', (ev) => { ev.preventDefault(); sendKey(false, ev.code); });
  window.addEventListener('blur', () => sendRaw(MSG.RELEASE_ALL));

  connectBtn.addEventListener('click', connect);
  disconnectBtn.addEventListener('click', disconnect);
  sasBtn.addEventListener('click', () => sendRaw(MSG.SEND_SAS));
  clipBtn.addEventListener('click', async () => {
    if (navigator.clipboard && navigator.clipboard.readText) {
      const txt = await navigator.clipboard.readText().catch(() => '');
      if (txt) sendRaw(MSG.CLIPBOARD_SET, enc.encode(txt));
    }
  });
  fullBtn.addEventListener('click', () => canvas.requestFullscreen?.());
  displaySelect.addEventListener('change', () => sendJSON(MSG.STREAM_CONFIG, { display_id: displaySelect.value }));
  codecSelect.addEventListener('change', () => sendJSON(MSG.STREAM_CONFIG, { codec: codecSelect.value }));
  fpsSelect.addEventListener('change', () => sendJSON(MSG.STREAM_CONFIG, { fps: Number(fpsSelect.value) }));
  matchRes.addEventListener('change', () => sendJSON(MSG.STREAM_CONFIG, {
    match_resolution: matchRes.checked,
    target_width: Math.round(window.innerWidth * (window.devicePixelRatio || 1)),
    target_height: Math.round(window.innerHeight * (window.devicePixelRatio || 1)),
  }));

  refreshServers();
})();
