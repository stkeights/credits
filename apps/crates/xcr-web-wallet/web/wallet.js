// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

    const CSRF = (document.querySelector('meta[name="xcr-csrf"]')?.getAttribute('content') || '');
    const BITS_PER_XCR = 1_000_000_000_000n;
    const MAX_U128 = (1n << 128n) - 1n;
    let posWatchTimer = null;
    let toastTimer = null;
    let qrScanTimer = null;
    let qrScanStream = null;
    let agentPollTimer = null;
    let stealthPollTimer = null;
    let walletEncryptedAndUnlocked = false;
    let loadedReceipts = [];

    async function parseJsonResponse(resp) {
      const text = await resp.text();
      let data = null;
      try {
        data = text ? JSON.parse(text) : {};
      } catch (_) {
        data = { ok: false, accepted: false, error: `HTTP ${resp.status}: ${text.slice(0, 120) || resp.statusText}` };
      }
      if (data && typeof data === 'object' && !Array.isArray(data)) {
        Object.defineProperty(data, '_ok', { value: resp.ok, enumerable: false });
        Object.defineProperty(data, '_status', { value: resp.status, enumerable: false });
        if (!resp.ok && !data.error) {
          data.error = `HTTP ${resp.status} ${resp.statusText || ''}`.trim();
        }
      }
      return data;
    }

    async function apiGet(url, extraHeaders) {
      try {
        const resp = await fetch(url, extraHeaders ? { headers: extraHeaders } : undefined);
        return await parseJsonResponse(resp);
      } catch (e) {
        return { ok: false, accepted: false, error: String(e), _ok: false, _status: 0 };
      }
    }

    async function apiPost(url, jsonBody) {
      const headers = { 'X-XCR-CSRF': CSRF, 'X-XCR-Token': CSRF };
      const init = { method: 'POST', headers };
      if (jsonBody !== undefined) {
        headers['Content-Type'] = 'application/json';
        init.body = JSON.stringify(jsonBody);
      }
      try {
        const resp = await fetch(url, init);
        return await parseJsonResponse(resp);
      } catch (e) {
        return { ok: false, accepted: false, error: String(e), _ok: false, _status: 0 };
      }
    }

    async function rpcPost(payload) {
      try {
        const resp = await fetch('/rpc', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-XCR-CSRF': CSRF, 'X-XCR-Token': CSRF },
          body: JSON.stringify(payload)
        });
        return await parseJsonResponse(resp);
      } catch (e) {
        return { error: String(e), _ok: false, _status: 0 };
      }
    }

    function setTone(el, tone) {
      if (!el) return;
      el.classList.remove('text-green', 'text-gold', 'text-danger', 'text-muted');
      if (tone) el.classList.add(tone);
    }

    function showToast(msg) {
      const t = document.getElementById('toast');
      t.textContent = msg;
      t.classList.add('show');
      if (toastTimer) clearTimeout(toastTimer);
      toastTimer = setTimeout(() => {
        t.classList.remove('show');
        toastTimer = null;
      }, 5500);
    }

    async function refresh() {
      const r = await apiGet('/api/state');
      if (!r || !r._ok) return;
      document.getElementById('epochPill').textContent = `Epoch ${r.epoch} (${r.phase})`;
      document.getElementById('supplyPill').textContent = `Supply: ${r.circulating_supply}`;
      document.getElementById('burnPill').textContent = `Burned: ${r.total_burned}`;
      const lp = document.getElementById('lockPill');
      if (r.locked) {
        walletEncryptedAndUnlocked = false;
        lp.textContent = '🔒 Locked (encrypted)';
        setTone(lp, 'text-gold');
      } else {
        walletEncryptedAndUnlocked = !!r.encrypted_on_disk;
        lp.textContent = r.encrypted_on_disk ? '🔓 Encrypted & Unlocked' : '🔓 Unlocked';
        setTone(lp, 'text-green');
      }
      const curRow = document.getElementById('walletCurPassRow');
      if (curRow) curRow.classList.toggle('hidden', !walletEncryptedAndUnlocked);
      const faucetBtn = document.getElementById('faucetBtn');
      if (faucetBtn) faucetBtn.classList.toggle('hidden', r.network === 'mainnet');
      const vaultAmtEl = document.getElementById('vaultAmt');
      const vaultBtnEl = document.getElementById('vaultQueueBtn');
      const vaultNoteEl = document.getElementById('vaultNote');
      if (r.live_mode) {
        if (vaultAmtEl) vaultAmtEl.disabled = true;
        if (vaultBtnEl) vaultBtnEl.disabled = true;
        if (vaultNoteEl) vaultNoteEl.textContent = 'PQ Vault (standalone practice mode only)';
      } else {
        if (vaultAmtEl) vaultAmtEl.disabled = false;
        if (vaultBtnEl) vaultBtnEl.disabled = false;
        if (vaultNoteEl) vaultNoteEl.textContent = 'PQ Vault (24h Lock)';
      }
      document.getElementById('pocketBal').textContent = r.pocket_balance;
      if (r.pocket_address) document.getElementById('pocketAddr').textContent = r.pocket_address;
      if (r.stealth_uri) document.getElementById('stealthUri').value = r.stealth_uri;
      document.getElementById('dailyCap').textContent = `${r.pocket_daily_spent} / ${r.pocket_daily_limit}`;
      document.getElementById('pocketNonce').textContent = r.pocket_nonce;
      document.getElementById('vaultBal').textContent = r.vault_balance;

      const box = document.getElementById('vaultPending');
      box.textContent = '';
      (r.vault_pending || []).forEach(w => {
        const div = document.createElement('div');
        div.className = 'receipt';
        const row = document.createElement('div');
        row.className = 'row';
        const label = document.createElement('span');
        label.appendChild(document.createTextNode(`#${w.id}: `));
        const amt = document.createElement('b');
        amt.textContent = String(w.amount ?? '');
        label.appendChild(amt);
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'warn btn-sm';
        btn.textContent = 'Cancel';
        const wid = Number(w.id);
        btn.addEventListener('click', () => cancelVault(wid));
        row.appendChild(label);
        row.appendChild(btn);
        div.appendChild(row);
        box.appendChild(div);
      });

      const hist = await apiGet('/api/history');
      const hbox = document.getElementById('historyFeed');
      if (hist.entries && hist.entries.length > 0) {
        hbox.innerHTML = hist.entries.slice().reverse().map(e => `
          <div class="receipt">
            <div class="row"><strong class="${String(e.kind).includes('in') || e.kind === 'received' ? 'text-green' : 'text-gold'}">${esc(String(e.kind).toUpperCase())}</strong><span class="mono">${esc(e.amount)}</span></div>
            ${e.memo ? `<div>Memo: <b>${esc(e.memo)}</b></div>` : ''}
            <div class="mono text-muted">${esc(e.reference)}</div>
          </div>
        `).join('');
      } else {
        hbox.innerHTML = `<span class="text-muted fs-12">${r.locked ? 'Unlock wallet to view activity.' : 'No activity recorded yet.'}</span>`;
      }

      const cRes = await apiGet('/api/contacts');
      const cBox = document.getElementById('contactPills');
      cBox.textContent = '';
      (cRes.contacts || []).forEach(c => {
        const span = document.createElement('span');
        span.className = 'chip-btn';
        span.textContent = `@${c.alias}`;
        span.addEventListener('click', () => { document.getElementById('payTo').value = `@${c.alias}`; });
        cBox.appendChild(span);
      });

      const sRes = await apiGet('/api/subs');
      const sBox = document.getElementById('subsList');
      sBox.textContent = '';
      (sRes.mandates || []).forEach(m => {
        const card = document.createElement('div');
        card.className = 'receipt';
        const row = document.createElement('div');
        row.className = 'row';
        const title = document.createElement('span');
        const strong = document.createElement('b');
        strong.textContent = `#${m.id} ${m.label}`;
        title.appendChild(strong);
        title.appendChild(document.createTextNode(` (${m.amount})`));
        row.appendChild(title);
        if (m.active) {
          const cancelBtn = document.createElement('button');
          cancelBtn.type = 'button';
          cancelBtn.className = 'warn btn-xs';
          cancelBtn.textContent = 'Cancel';
          const sid = Number(m.id);
          cancelBtn.addEventListener('click', () => cancelSub(sid));
          row.appendChild(cancelBtn);
        } else {
          const status = document.createElement('span');
          status.className = 'text-muted';
          status.textContent = 'Cancelled';
          row.appendChild(status);
        }
        const meta = document.createElement('div');
        meta.className = 'mono text-muted';
        meta.textContent = `Cycles paid: ${m.cycles} · To: ${m.recipient}`;
        card.appendChild(row);
        card.appendChild(meta);
        sBox.appendChild(card);
      });
    }

    function parseXcrUriIntoFields(raw) {
      const s = raw.trim();
      if (s.startsWith('xcr://claim#')) {
        document.getElementById('claimVouchInput').value = s;
        return;
      }
      const body = s.startsWith('xcr:') ? s.slice(4) : s;
      const [dest, q] = body.split('?');
      if (dest) document.getElementById('payTo').value = decodeURIComponent(dest);
      if (q) {
        const params = new URLSearchParams(q);
        const rawChips = params.get('chips');
        if (rawChips) {
          const trimmedChips = rawChips.trim();
          if (trimmedChips.length <= 29 && /^\d+$/.test(trimmedChips)) {
            const chips = BigInt(trimmedChips);
            if (chips * 10_000_000_000n <= MAX_U128) {
              document.getElementById('payAmount').value = `${chips / 100n}.${String(chips % 100n).padStart(2, '0')}`;
            }
          }
        }
        const rawBits = params.get('bits');
        if (rawBits) {
          const trimmedBits = rawBits.trim();
          if (trimmedBits.length <= 39 && /^\d+$/.test(trimmedBits)) {
            const parsedBits = BigInt(trimmedBits);
            if (parsedBits <= MAX_U128) {
              document.getElementById('payAmount').value = formatBitsToXcr(parsedBits);
            }
          }
        }
        const inv = params.get('inv') || '';
        const memo = params.get('memo') || '';
        const combined = inv && memo ? `${inv}: ${memo}` : (inv || memo);
        if (combined) document.getElementById('payInvoice').value = combined;
      }
    }

    function applyScannedUri() { parseXcrUriIntoFields(document.getElementById('scanInput').value); }

    function stopCameraScan() {
      if (qrScanTimer) {
        clearInterval(qrScanTimer);
        qrScanTimer = null;
      }
      if (qrScanStream) {
        qrScanStream.getTracks().forEach(t => t.stop());
        qrScanStream = null;
      }
      const video = document.getElementById('qrVideo');
      if (video) {
        video.srcObject = null;
        video.classList.add('hidden');
      }
      const stopBtn = document.getElementById('stopCamBtn');
      if (stopBtn) stopBtn.classList.add('hidden');
    }

    async function startCameraScan() {
      stopCameraScan();
      const video = document.getElementById('qrVideo');
      if (!('BarcodeDetector' in window) || !navigator.mediaDevices) {
        showToast('Paste any xcr: URI into the input box on browsers without BarcodeDetector.');
        return;
      }
      try {
        qrScanStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
        video.srcObject = qrScanStream;
        video.classList.remove('hidden');
        const stopBtn = document.getElementById('stopCamBtn');
        if (stopBtn) stopBtn.classList.remove('hidden');
        await video.play();
        const detector = new BarcodeDetector({ formats: ['qr_code'] });
        qrScanTimer = setInterval(async () => {
          const codes = await detector.detect(video).catch(() => []);
          if (codes.length > 0) {
            stopCameraScan();
            document.getElementById('scanInput').value = codes[0].rawValue;
            parseXcrUriIntoFields(codes[0].rawValue);
          }
        }, 250);
      } catch (e) {
        stopCameraScan();
        showToast(`Camera unavailable: ${e && e.message ? e.message : e}`);
      }
    }

    async function encryptOrUnlock() {
      const pwEl = document.getElementById('walletPass');
      const curEl = document.getElementById('walletCurPass');
      const pw = pwEl.value;
      const body = { password: pw };
      if (walletEncryptedAndUnlocked) {
        const cur = curEl ? curEl.value : '';
        if (!cur) {
          const out = document.getElementById('lightOut');
          setTone(out, 'text-gold');
          out.textContent = 'Enter your current passphrase in the masked field below to rotate passphrases.';
          if (curEl) curEl.focus();
          return;
        }
        body.current_password = cur;
      }
      const r = await apiPost('/api/wallet/unlock', body);
      pwEl.value = '';
      if (curEl) curEl.value = '';
      const out = document.getElementById('lightOut');
      setTone(out, r.ok ? 'text-green' : 'text-danger');
      out.textContent = r.message || (r.ok ? '✓ Keystore ready' : r.error);
      await refresh();
    }

    async function lockWallet() {
      if (posWatchTimer) {
        clearInterval(posWatchTimer);
        posWatchTimer = null;
      }
      stopCameraScan();
      await apiPost('/api/wallet/lock');
      loadedReceipts = [];
      ['walletPass', 'walletCurPass', 'backupBox', 'shamirBox', 'vouchUriBox', 'claimVouchInput'].forEach(id => {
        const el = document.getElementById(id);
        if (el) el.value = '';
      });
      const vImg = document.getElementById('vouchQrImg');
      if (vImg) vImg.removeAttribute('src');
      const vOut = document.getElementById('vouchOut');
      if (vOut) vOut.classList.add('hidden');
      const rList = document.getElementById('receiptList');
      if (rList) rList.textContent = '';
      const out = document.getElementById('lightOut');
      setTone(out, 'text-gold');
      out.textContent = '🔒 Master seed scrubbed from RAM';
      await refresh();
    }

    async function saveContact() {
      const alias = encodeURIComponent(document.getElementById('newAlias').value);
      const uri = encodeURIComponent(document.getElementById('payTo').value);
      const r = await apiPost(`/api/contacts/add?alias=${alias}&uri=${uri}`);
      const out = document.getElementById('lightOut');
      setTone(out, r.saved ? 'text-green' : 'text-danger');
      out.textContent = r.saved ? `✓ Saved contact @${r.alias}` : `Error: ${r.error}`;
      document.getElementById('newAlias').value = '';
      await refresh();
    }

    async function tapPay() {
      const amt = encodeURIComponent(document.getElementById('payAmount').value);
      const inv = encodeURIComponent(document.getElementById('payInvoice').value);
      const to = encodeURIComponent(document.getElementById('payTo').value);
      const res = await apiPost(`/api/pay?amount=${amt}&invoice=${inv}&to=${to}`);
      const box = document.getElementById('posResult');
      if (res.accepted) {
        const warnHtml = res.announce_ok === false
          ? `<div class="text-gold fw-700">⚠ Stealth announcement warning: ${esc(res.announce_warning || 'announcement failed — recipient may not auto-detect output')}</div>`
          : '';
        box.innerHTML = `
          <div class="text-green fw-700">✓ 1-RTT FINALIZED (${esc(res.latency_ms ?? res.estimated_latency_ms ?? 0)} ms | ${esc(res.bulletproof_bytes)}B Bulletproof)</div>
          <div class="mono">Tx: ${esc(String(res.tx_id).slice(0, 24))}...</div>
          <div>Fee: <b>${esc(res.fee_worker)}</b> worker + <b>${esc(res.fee_endurance)}</b> endurance + <b>${esc(res.fee_burned)}</b> burned</div>
          <div>Encrypted Memo: <b>${esc(res.decrypted_invoice)}</b></div>
          ${warnHtml}
        `;
      } else {
        box.innerHTML = `<div class="text-danger fw-700">Rejected: ${esc(res.error)}</div>`;
      }
      await refresh();
    }

    async function createPosQr() {
      const rawAmt = document.getElementById('regAmount').value.trim();
      const amt = encodeURIComponent(rawAmt);
      const memo = encodeURIComponent(document.getElementById('regMemo').value);
      const randBytes = new Uint8Array(8);
      crypto.getRandomValues(randBytes);
      const inv = 'POS-' + Array.from(randBytes, b => b.toString(16).padStart(2, '0')).join('');
      const wantReceipt = document.getElementById('regReceipt').checked ? '&receipt=1' : '';
      const r = await apiGet(`/api/invoice-uri?amount=${amt}&invoice=${encodeURIComponent(inv)}&memo=${memo}${wantReceipt}`);
      if (!r._ok || !r.uri) {
        document.getElementById('regStatus').innerHTML = `<div class="text-danger fw-700">Error: ${esc(r.error || 'Could not open checkout invoice')}</div>`;
        return;
      }
      document.getElementById('regQrImg').src = `/api/qr.svg?data=${encodeURIComponent(r.uri)}`;
      document.getElementById('regUriText').textContent = r.uri.slice(0, 52) + '…';
      document.getElementById('regQrWrap').classList.remove('hidden');
      document.getElementById('regStatus').innerHTML = `<span class="text-gold">Watching 1-byte view tags for <b>${esc(inv)}</b> (${esc(rawAmt)} XCR)...</span>`;
      if (posWatchTimer) clearInterval(posWatchTimer);
      posWatchTimer = setInterval(async () => {
        await apiPost('/api/scan-stealth');
        const st = await apiGet(`/api/checkout-status?inv=${encodeURIComponent(inv)}&min_xcr=${amt}`);
        if (st.paid) {
          clearInterval(posWatchTimer);
          posWatchTimer = null;
          document.getElementById('regStatus').innerHTML = `<div class="paid-banner">✓ PAID &amp; SETTLED: +${esc(st.amount)}<br/><span class="mono">${esc(inv)}</span></div>`;
          watchReceipt(inv);
          await refresh();
        }
      }, 1500);
    }

    function esc(s) {
      return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    }

    async function watchReceipt(inv) {
      for (let i = 0; i < 10; i++) {
        const st = await apiGet(`/api/checkout-status?inv=${encodeURIComponent(inv)}`);
        if (st.receipt) {
          // Travel-rule details are in the receipt book (/api/receipts), not in the public poll.
          const extra = st.refundable ? ' · refundable privately' : '';
          document.getElementById('regStatus').insertAdjacentHTML('beforeend', `<div class="mono text-green">Receipt received${extra}</div>`);
          return;
        }
        await new Promise(r => setTimeout(r, 1500));
      }
    }

    async function loadReceipts() {
      const r = await apiGet('/api/receipts', { 'X-XCR-CSRF': CSRF, 'X-XCR-Token': CSRF });
      const box = document.getElementById('receiptList');
      box.textContent = '';
      if (!r._ok || !r.receipts || r.receipts.length === 0) {
        loadedReceipts = [];
        const span = document.createElement('span');
        span.className = 'text-muted';
        span.textContent = r.locked ? 'Unlock the wallet to see receipts.' : (r.error || 'No receipts yet.');
        box.appendChild(span);
        return;
      }
      loadedReceipts = r.receipts;
      loadedReceipts.forEach(x => {
        const card = document.createElement('div');
        card.className = 'receipt grid-gap-4';

        const top = document.createElement('div');
        const b = document.createElement('b');
        b.textContent = x.amount;
        top.appendChild(b);
        top.appendChild(document.createTextNode(' ' + (x.invoice || '') + ' '));
        const meta = document.createElement('span');
        meta.className = 'text-muted';
        meta.textContent = `${x.received} · from ${x.payer}${x.confirmed ? ' · confirmed on chain' : ' · match it to your deposit'}`;
        top.appendChild(meta);
        card.appendChild(top);

        if (x.travel_rule) {
          const tr = document.createElement('div');
          tr.className = 'mono fs-12';
          tr.textContent = `Travel rule: ${x.travel_rule} `;
          const copyBtn = document.createElement('button');
          copyBtn.type = 'button';
          copyBtn.className = 'sec';
          copyBtn.textContent = 'Copy IVMS101';
          copyBtn.addEventListener('click', () => copyIvms(x));
          tr.appendChild(copyBtn);
          card.appendChild(tr);
        }

        if (x.refundable) {
          const rRow = document.createElement('div');
          rRow.className = 'flex-row';
          const amtInput = document.createElement('input');
          amtInput.type = 'text';
          amtInput.placeholder = `Refund XCR (paid ${x.amount})`;
          amtInput.autocomplete = 'off';
          amtInput.spellcheck = false;
          amtInput.className = 'flex-1';
          const refBtn = document.createElement('button');
          refBtn.type = 'button';
          refBtn.textContent = 'Refund privately';
          refBtn.addEventListener('click', () => refundReceipt(x, amtInput.value.trim()));
          rRow.appendChild(amtInput);
          rRow.appendChild(refBtn);
          card.appendChild(rRow);
        } else {
          const noRef = document.createElement('span');
          noRef.className = 'text-muted';
          noRef.textContent = x.refunded_any ? ('Refunded ' + x.refunded) : 'No return address';
          card.appendChild(noRef);
        }
        box.appendChild(card);
      });
    }

    function copyIvms(rec) {
      const json = JSON.stringify(rec.ivms101, null, 2);
      navigator.clipboard.writeText(json).then(() => showToast('IVMS101 JSON copied'));
    }

    async function refundReceipt(rec, amt) {
      if (!amt) {
        showToast('Enter a refund amount in XCR first.');
        return;
      }
      const res = await apiPost(`/api/refund?id=${encodeURIComponent(rec.id)}&amount=${encodeURIComponent(amt)}`);
      showToast(res.accepted ? res.message : `Refund failed: ${res.error}`);
      await loadReceipts();
      await refresh();
    }

    async function makeDepositLink() {
      const vasp = encodeURIComponent(document.getElementById('depositVasp').value);
      const r = await apiGet(`/api/invoice-uri?pocket=1&receipt=1&tr=1&amount=0&vasp=${vasp}`);
      document.getElementById('depositLinkBox').value = r.uri || (r.error || 'Error');
    }

    async function publishReserves() {
      const label = encodeURIComponent(document.getElementById('resLabel').value);
      const pad = encodeURIComponent(document.getElementById('resPad').value || '0');
      const body = document.getElementById('resCsv').value;
      document.getElementById('resStatus').textContent = 'Building proofs…';
      let res;
      try {
        const resp = await fetch(`/api/reserves/publish?label=${label}&pad=${pad}`, {
          method: 'POST',
          headers: { 'X-XCR-CSRF': CSRF, 'X-XCR-Token': CSRF },
          body
        });
        res = await parseJsonResponse(resp);
      } catch (e) {
        res = { accepted: false, error: String(e) };
      }
      if (res.accepted) {
        document.getElementById('resStatus').textContent = `✓ Published: ${res.assets} held covers ${res.customers} customers (${res.leaves} entries). Anyone can check /api/reserves.`;
        document.getElementById('resEntries').value = 'customer,entry\n' + res.entries.map(e => `${e.customer},${e.entry}`).join('\n');
      } else {
        document.getElementById('resStatus').textContent = `Error: ${res.error}`;
      }
    }

    async function mintVoucher() {
      const amt = encodeURIComponent(document.getElementById('vouchAmount').value);
      const memo = encodeURIComponent(document.getElementById('vouchMemo').value);
      const res = await apiPost(`/api/voucher/create?amount=${amt}&memo=${memo}`);
      const statusEl = document.getElementById('vouchStatus');
      if (res.accepted) {
        try {
          const qrResp = await fetch('/api/qr.svg', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'X-XCR-CSRF': CSRF,
              'X-XCR-Token': CSRF
            },
            body: JSON.stringify({ data: res.uri })
          });
          if (qrResp.ok) {
            const svg = await qrResp.text();
            document.getElementById('vouchQrImg').src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg);
          }
        } catch (_) {}
        document.getElementById('vouchUriBox').value = res.uri;
        document.getElementById('vouchOut').classList.remove('hidden');
        const warn = res.announce_ok === false
          ? ` ⚠ ${res.announce_warning || 'stealth announce warning'}`
          : '';
        setTone(statusEl, res.announce_ok === false ? 'text-gold' : 'text-green');
        statusEl.textContent = `✓ Locked voucher (${res.latency_ms} ms — copy link/QR now; secret is not stored in History)${warn}`;
        await refresh();
      } else {
        setTone(statusEl, 'text-danger');
        statusEl.textContent = `Error: ${res.error}`;
      }
    }

    async function redeemVoucher() {
      const inputEl = document.getElementById('claimVouchInput');
      const uri = inputEl.value.trim();
      const res = await apiPost('/api/voucher/claim', { uri });
      const statusEl = document.getElementById('vouchStatus');
      if (res.accepted) {
        inputEl.value = '';
        setTone(statusEl, 'text-green');
        statusEl.textContent = `✓ Redeemed +${res.amount} into Pocket!`;
        await refresh();
      } else {
        setTone(statusEl, 'text-danger');
        statusEl.textContent = `Claim failed: ${res.error}`;
      }
    }

    async function revealBackup() {
      const pw = document.getElementById('walletPass').value;
      const res = await apiPost('/api/export-mnemonic', { password: pw });
      document.getElementById('walletPass').value = '';
      if (res.words) {
        document.getElementById('backupBox').value = res.words;
        document.getElementById('backupStatus').textContent = 'Write these 24 words on paper (never share online).';
      } else if (res.password_required) {
        document.getElementById('backupStatus').textContent = `${res.error} Type it in the passphrase box, then tap Reveal again.`;
      } else {
        document.getElementById('backupStatus').textContent = res.error || 'Unlock wallet first.';
      }
    }

    async function restoreBackup() {
      const words = document.getElementById('backupBox').value;
      const password = document.getElementById('walletPass').value;
      const res = await apiPost('/api/recover', { words, password });
      document.getElementById('walletPass').value = '';
      document.getElementById('backupStatus').textContent = res.recovered
        ? `✓ Restored Pocket ${res.pocket_address}`
        : `Error: ${res.error}`;
      await refresh();
    }

    async function verifyLight() {
      const res = await apiGet('/api/light-verify');
      const out = document.getElementById('lightOut');
      if (res._ok && res.verified === true) {
        setTone(out, 'text-green');
        out.textContent = `✓ Merkle verified (${res.proof_bytes}B, root ${String(res.root || '').slice(0, 14)}...)`;
      } else {
        setTone(out, 'text-danger');
        out.textContent = `✗ Merkle verification FAILED (${res.error || res.root || 'proof unverified'})`;
      }
    }

    async function scanStealth() {
      const res = await apiPost('/api/scan-stealth');
      const out = document.getElementById('lightOut');
      if (!res._ok) {
        setTone(out, 'text-danger');
        out.textContent = `Error: ${res.error}`;
        return;
      }
      setTone(out, 'text-green');
      const m = (res.memos && res.memos.length) ? ` [${res.memos.join(', ')}]` : '';
      out.textContent = `✓ Scanned ${res.scanned} -> Claimed ${res.claimed} (${res.amount})${m}`;
      await refresh();
    }

    async function claimFaucet() {
      const r = await apiPost('/api/faucet');
      if (r.error) showToast(r.error);
      else if (r.info) showToast(r.info);
      await refresh();
    }
    async function queueVault() {
      const v = encodeURIComponent(document.getElementById('vaultAmt').value);
      const r = await apiPost(`/api/vault/queue?credits=${v}`);
      if (!r.queued && r.error) showToast(r.error);
      await refresh();
    }
    async function cancelVault(id) {
      const r = await apiPost(`/api/vault/cancel?id=${encodeURIComponent(id)}`);
      if (!r.cancelled && r.error) showToast(r.error);
      await refresh();
    }

    async function addSub() {
      const l = encodeURIComponent(document.getElementById('subLabel').value);
      const t = encodeURIComponent(document.getElementById('subTo').value);
      const a = encodeURIComponent(document.getElementById('subAmt').value);
      const r = await apiPost(`/api/subs/add?label=${l}&to=${t}&amount=${a}&interval=2592000`);
      if (!r.ok && r.error) showToast(r.error);
      await refresh();
    }
    async function cancelSub(id) { await apiPost(`/api/subs/cancel?id=${encodeURIComponent(id)}`); await refresh(); }
    async function runSubs() {
      const r = await apiPost('/api/subs/run');
      showToast(`✓ Executed ${r.paid || 0} due subscription(s)`);
      await refresh();
    }
    function parseBatchLegsForJson(raw) {
      const trimmed = raw.trim();
      if (trimmed.startsWith('[')) {
        return JSON.parse(trimmed);
      }
      const legs = [];
      for (const entry of trimmed.split(/[\n,]+/).map(s => s.trim()).filter(Boolean)) {
        const colons = [];
        for (let i = 0; i < entry.length; i++) if (entry[i] === ':') colons.push(i);
        if (colons.length >= 2) {
          const c1 = colons[colons.length - 2];
          const c2 = colons[colons.length - 1];
          const maybeAmt = entry.slice(c1 + 1, c2).trim();
          if (/^\d+(\.\d+)?$/.test(maybeAmt)) {
            legs.push({
              to: entry.slice(0, c1).trim(),
              amount: maybeAmt,
              memo: entry.slice(c2 + 1).trim() || 'Batch'
            });
            continue;
          }
        }
        if (colons.length >= 1) {
          const last = colons[colons.length - 1];
          legs.push({
            to: entry.slice(0, last).trim(),
            amount: entry.slice(last + 1).trim(),
            memo: 'Batch'
          });
        } else {
          legs.push({ to: entry, amount: '', memo: 'Batch' });
        }
      }
      return legs;
    }
    async function sendBatch() {
      let legs;
      try {
        legs = parseBatchLegsForJson(document.getElementById('batchBox').value);
      } catch (e) {
        document.getElementById('batchOut').textContent = `Error: invalid batch JSON (${e.message})`;
        return;
      }
      const r = await apiPost('/api/pay-multi', legs);
      document.getElementById('batchOut').textContent = r.ok ? `✓ Settled ${r.settled} batch payments!` : `Error: ${r.error}`;
      await refresh();
    }
    async function splitShamir() {
      const password = document.getElementById('walletPass').value;
      const r = await apiPost('/api/shamir/split', { k: 2, n: 3, password });
      document.getElementById('walletPass').value = '';
      if (r.ok) {
        document.getElementById('shamirBox').value = r.shares.join('\n');
      } else {
        showToast(r.error || 'Enter wallet passphrase first');
      }
    }
    async function combineShamir() {
      const shares = document.getElementById('shamirBox').value;
      const password = document.getElementById('walletPass').value;
      const r = await apiPost('/api/shamir/combine', { shares, password });
      document.getElementById('walletPass').value = '';
      showToast(r.ok ? `✓ Reconstructed Pocket ${r.pocket_address}` : `Error: ${r.error}`);
      await refresh();
    }
    async function coldSignUi() {
      const unsigned = document.getElementById('coldIn').value.trim();
      const rev = await apiPost('/api/cold/review', { unsigned });
      if (!rev.ok) {
        document.getElementById('coldIn').value = rev.error || 'Failed to decode request';
        return;
      }
      const warnLine = rev.warning ? `\n\nWARNING: ${rev.warning}` : '';
      const approved = confirm(`Review cold request BEFORE signing:\n\n${(rev.review || []).join('\n')}${warnLine}\n\nSign this request with your wallet key?`);
      if (!approved) {
        showToast('Signing cancelled.');
        return;
      }
      const r = await apiPost('/api/cold/sign', { unsigned });
      document.getElementById('coldIn').value = r.ok ? r.signed_uri : (r.error || 'Failed');
      if (r.ok) showToast('✓ Cold request signed');
    }
    async function signMultisig() {
      const policy = document.getElementById('msigPolicy').value.trim();
      const unsigned = document.getElementById('msigUnsigned').value.trim();
      const rev = await apiPost('/api/multisig/review', { policy, unsigned });
      if (!rev.ok) {
        document.getElementById('msigBox').value = rev.error || 'Failed to decode multisig request';
        return;
      }
      const warnLine = rev.warning ? `\n\nWARNING: ${rev.warning}` : '';
      const approved = confirm(`Review ${rev.threshold}-of-${rev.members} multisig request BEFORE signing:\n\n${(rev.review || []).join('\n')}${warnLine}\n\nSign this member share?`);
      if (!approved) {
        showToast('Multisig signing cancelled.');
        return;
      }
      const r = await apiPost('/api/multisig/sign', { policy, unsigned });
      document.getElementById('msigBox').value = r.ok ? r.share_uri : (r.error || 'Failed');
      if (r.ok) showToast('✓ Multisig member share signed');
    }
    let activeChanId = '';
    let activeChanDepositBits = 0n;
    let activeChanCumulativeBits = 0n;
    function parseXcrToBits(raw) {
      const s = String(raw || '').trim();
      if (!/^\d+(\.\d{1,12})?$/.test(s)) return 0n;
      const [whole, frac = ''] = s.split('.');
      const total = BigInt(whole) * BITS_PER_XCR + BigInt(frac.padEnd(12, '0'));
      if (total > MAX_U128) return 0n;
      return total;
    }
    function formatBitsToXcr(bits) {
      const val = typeof bits === 'bigint' ? bits : BigInt(bits);
      if (val < 0n) return '0.000000000000';
      const whole = val / BITS_PER_XCR;
      const frac = String(val % BITS_PER_XCR).padStart(12, '0');
      return `${whole}.${frac}`;
    }
    async function lockHtlcSwap() {
      const toEl = document.getElementById('htlcTo');
      const rawTo = (toEl && toEl.value.trim()) || document.getElementById('payTo').value.trim();
      const to = encodeURIComponent(rawTo);
      const a = encodeURIComponent(document.getElementById('htlcAmt').value);
      const s = encodeURIComponent(document.getElementById('htlcAsset').value);
      const r = await apiPost(`/api/htlc/lock?to=${to}&amount=${a}&asset=${s}&counter=0.001`);
      document.getElementById('chanBox').value = r.ok ? `HTLC=${r.escrow_id}\nPREIMAGE=${r.preimage}\nYour XCR is locked until ${new Date(r.expiry_unix * 1000).toLocaleString()}.\nThe other side's lock must run out by ${new Date(r.counter_lock_must_expire_by_unix * 1000).toLocaleString()} (${Math.round(r.counter_lock_secs / 60)} minutes from when they lock). Do not claim from a lock that runs out later than that.\nBefore you claim (which reveals the secret), wait until their lock is final: on Ethereum, in a finalized block; on a rollup, in a block the rollup reports as finalized. Then claim at once, well before their lock runs out.` : r.error;
      await refresh();
    }
    async function openChan() {
      const toEl = document.getElementById('htlcTo');
      const rawTo = (toEl && toEl.value.trim()) || document.getElementById('payTo').value.trim();
      const depStr = (document.getElementById('chanDep').value || '5.00').trim();
      const depBits = parseXcrToBits(depStr);
      if (depBits <= 0n) {
        showToast('Enter a valid PayChan deposit amount in XCR.');
        return;
      }
      const r = await apiPost(`/api/paychan/open?to=${encodeURIComponent(rawTo)}&amount=${encodeURIComponent(depStr)}`);
      if (r.ok) {
        activeChanId = r.channel_id;
        activeChanDepositBits = depBits;
        activeChanCumulativeBits = 0n;
        document.getElementById('chanBox').value = r.channel_id;
        document.getElementById('chanStatus').textContent = `Channel open: 0.000000000000 / ${formatBitsToXcr(depBits)} XCR signed`;
      } else {
        document.getElementById('chanStatus').textContent = `Error: ${r.error || 'Failed to open channel'}`;
      }
      await refresh();
    }
    async function tickChan() {
      const cid = activeChanId || document.getElementById('chanBox').value.trim();
      const stepStr = (document.getElementById('chanStep').value || '1.25').trim();
      const stepBits = parseXcrToBits(stepStr);
      if (!cid || stepBits <= 0n) {
        showToast('Open a channel (or enter a 64-hex channel ID) and positive tick step.');
        return;
      }
      const nextBits = activeChanCumulativeBits + stepBits;
      if (activeChanDepositBits > 0n && nextBits > activeChanDepositBits) {
        showToast(`Cumulative ${formatBitsToXcr(nextBits)} XCR exceeds channel deposit ${formatBitsToXcr(activeChanDepositBits)} XCR.`);
        return;
      }
      const nextXcr = formatBitsToXcr(nextBits);
      const r = await apiPost(`/api/paychan/tick?cid=${encodeURIComponent(cid)}&amount=${encodeURIComponent(nextXcr)}`);
      if (r.ok) {
        activeChanId = cid;
        activeChanCumulativeBits = nextBits;
        document.getElementById('chanBox').value = r.voucher;
        const cap = activeChanDepositBits > 0n ? ` / ${formatBitsToXcr(activeChanDepositBits)}` : '';
        document.getElementById('chanStatus').textContent = `Signed cumulative voucher: ${nextXcr}${cap} XCR`;
      } else {
        document.getElementById('chanStatus').textContent = `Error: ${r.error || 'Tick failed'}`;
      }
    }
    async function closeChan() {
      const v = encodeURIComponent(document.getElementById('chanBox').value.trim());
      const r = await apiPost(`/api/paychan/close?voucher=${v}`);
      if (r.ok) {
        activeChanId = '';
        activeChanDepositBits = 0n;
        activeChanCumulativeBits = 0n;
        document.getElementById('chanStatus').textContent = 'Channel settled.';
      }
      showToast(r.message || r.error || 'Closed');
      await refresh();
    }
    async function issueCheck() {
      const toEl = document.getElementById('chkTo');
      const rawTo = (toEl && toEl.value.trim()) || document.getElementById('payTo').value.trim();
      const m = encodeURIComponent(document.getElementById('chkMax').value);
      const r = await apiPost(`/api/check/issue?to=${encodeURIComponent(rawTo)}&amount=${m}`);
      document.getElementById('chkBox').value = r.ok ? r.uri : `Error: ${r.error || 'Failed to issue check'}`;
    }
    async function cashCheck() {
      const u = encodeURIComponent(document.getElementById('chkBox').value.trim());
      const m = encodeURIComponent(document.getElementById('chkMax').value);
      const r = await apiPost(`/api/check/cash?uri=${u}&amount=${m}`);
      showToast(r.message || r.error);
      await refresh();
    }
    async function cancelCheck() {
      const u = encodeURIComponent(document.getElementById('chkBox').value.trim());
      const r = await apiPost(`/api/check/cancel?uri=${u}`);
      showToast(r.message || r.error);
      await refresh();
    }
    async function issueLimitedKey() {
      const r = await apiPost('/api/limited-key/issue?amount=5.00');
      document.getElementById('keysTokensBox').value = r.ok ? r.uri : (r.error || 'Failed');
    }
    async function issueToken() {
      const t = 'VIP' + Math.floor(100 + Math.random() * 900);
      const r = await apiPost(`/api/token/issue?ticker=${encodeURIComponent(t)}&supply=1000`);
      document.getElementById('keysTokensBox').value = r.ok ? `${t} AssetID=${r.asset_id}` : (r.error || 'Failed');
      await refresh();
    }
    async function runSupplyCheck() {
      const res = await rpcPost({ jsonrpc: '2.0', id: 1, method: 'xcr_supplyCheck' });
      document.getElementById('rpcAuditBox').value = JSON.stringify(res.result || res.error);
    }
    async function testJsonRpc() {
      const res = await rpcPost({ jsonrpc: '2.0', id: 2, method: 'xcr_chainInfo' });
      document.getElementById('rpcAuditBox').value = JSON.stringify(res.result || res.error);
    }
    async function lookupOnchainHandle() {
      const n = document.getElementById('xcrHandleLookup').value.trim();
      const res = await rpcPost({ jsonrpc: '2.0', id: 3, method: 'xcr_resolveName', params: { name: n } });
      document.getElementById('orderHandleBox').value = JSON.stringify(res.result || res.error);
    }
    async function loadOrderBook() {
      const res = await rpcPost({ jsonrpc: '2.0', id: 4, method: 'xcr_getOrderbook' });
      document.getElementById('orderHandleBox').value = JSON.stringify(res.result || res.error);
    }
    async function loadPolls() {
      const res = await rpcPost({ jsonrpc: '2.0', id: 5, method: 'xcr_getPolls' });
      document.getElementById('govArtBox').value = JSON.stringify(res.result || res.error);
    }
    async function loadDeeds() {
      const res = await rpcPost({ jsonrpc: '2.0', id: 6, method: 'xcr_getDeeds' });
      document.getElementById('govArtBox').value = JSON.stringify(res.result || res.error);
    }
    async function loadPoolsAndPrices() {
      const res = await rpcPost({ jsonrpc: '2.0', id: 8, method: 'xcr_getLiquidityPools' });
      document.getElementById('poolsBox').value = JSON.stringify(res.result || res.error);
    }
    async function previewPayButton() {
      const r = await apiGet('/api/pay-button?amount=5.00&label=Coffee');
      document.getElementById('poolsBox').value = JSON.stringify(r);
    }

    async function loadMicropassSites() {
      const r = await apiGet('/api/micropass/sites');
      const box = document.getElementById('mpSites');
      box.textContent = '';
      if (r.locked) { box.textContent = 'Unlock the wallet to see site budgets.'; return; }
      if (!(r.sites || []).length) { box.textContent = 'No site has a budget.'; return; }
      r.sites.forEach(s => {
        const div = document.createElement('div');
        div.className = 'receipt';
        const name = document.createElement('div');
        name.className = 'mono';
        name.textContent = s.origin;
        const line = document.createElement('div');
        line.textContent = `${s.ceiling} at once · ${s.monthly} a month · ${s.spent_this_month} spent, ${s.left_this_month} left this month`;
        div.appendChild(name);
        div.appendChild(line);
        div.addEventListener('click', () => { document.getElementById('mpOrigin').value = s.origin; });
        box.appendChild(div);
      });
    }
    async function saveMicropassSite() {
      const q = new URLSearchParams({
        origin: document.getElementById('mpOrigin').value.trim(),
        monthly: document.getElementById('mpMonthly').value.trim(),
        ceiling: document.getElementById('mpCeiling').value.trim()
      });
      const r = await apiPost('/api/micropass/site?' + q.toString());
      showToast(r.ok ? '✓ Site budget saved' : (r.error || 'Could not save the budget'));
      if (r.ok) await loadMicropassSites();
    }

    let agentPaused = false;
    let agentFormFilled = false;
    async function loadAgent() {
      const r = await apiGet('/api/agent');
      if (!r || !r._ok) return;
      agentPaused = !!r.paused;
      if (!agentFormFilled) {
        // The form starts from the current limits, so saving one change keeps the others.
        agentFormFilled = true;
        const fill = (id, v) => { const m = String(v).match(/[0-9]+(\.[0-9]+)?/); document.getElementById(id).value = m ? m[0] : ''; };
        fill('agentPerCall', r.max_per_call);
        fill('agentPerDay', r.max_per_day);
        fill('agentConfirm', r.confirm_above);
        fill('agentRate', r.max_paid_calls_per_minute);
        document.getElementById('agentAllowed').value = (r.allowed_recipients || []).join(', ');
      }
      document.getElementById('agentPauseBtn').textContent = agentPaused ? 'Resume agent' : 'Pause agent';
      document.getElementById('agentSummary').textContent =
        `${r.paused ? 'PAUSED · ' : ''}${r.max_per_call} per payment · ${r.max_per_day} a day · asks above ${r.confirm_above} · ${r.max_paid_calls_per_minute} a minute · ${r.spent_today} spent today, ${r.remaining_today} left` +
        (r.pocket ? ` · agent Pocket ${r.pocket}` : '') +
        ((r.allowed_recipients || []).length ? ` · only ${r.allowed_recipients.length} recipient(s)` : '');
      const box = document.getElementById('agentApprovals');
      box.textContent = '';
      (r.approvals || []).filter(a => a.state === 'waiting').forEach(a => {
        const div = document.createElement('div');
        div.className = 'receipt';
        const line = document.createElement('div');
        line.textContent = `The agent asks to pay ${a.amount} (${a.what}) to ${a.recipient} for ${a.resource}`;
        const yes = document.createElement('button');
        yes.type = 'button';
        yes.textContent = 'Approve';
        yes.addEventListener('click', () => answerAgent(a.id, 'approve'));
        const no = document.createElement('button');
        no.type = 'button';
        no.className = 'sec';
        no.textContent = 'Decline';
        no.addEventListener('click', () => answerAgent(a.id, 'decline'));
        div.appendChild(line);
        div.appendChild(yes);
        div.appendChild(no);
        box.appendChild(div);
      });
    }
    async function saveAgentPolicy() {
      const q = new URLSearchParams();
      const put = (k, id) => { const v = document.getElementById(id).value.trim(); if (v !== '') q.set(k, v); };
      put('max_per_call', 'agentPerCall');
      put('max_per_day', 'agentPerDay');
      put('confirm_above', 'agentConfirm');
      put('max_paid_calls_per_minute', 'agentRate');
      q.set('allowed_recipients', document.getElementById('agentAllowed').value.trim());
      const r = await apiPost('/api/agent/policy?' + q.toString());
      showToast(r.saved ? '✓ Agent limits saved' : (r.error || 'Could not save the limits'));
      await loadAgent();
    }
    async function toggleAgentPause() {
      const r = await apiPost('/api/agent/policy?paused=' + (!agentPaused));
      showToast(r.saved ? (agentPaused ? '✓ Agent resumed' : '✓ Agent paused') : (r.error || 'Could not change it'));
      await loadAgent();
    }
    async function answerAgent(id, decision) {
      await apiPost(`/api/agent/approve?id=${encodeURIComponent(id)}&decision=${encodeURIComponent(decision)}`);
      await loadAgent();
    }
    loadAgent();
    agentPollTimer = setInterval(loadAgent, 5000);

    // Background Zero-Click Stealth Auto-Sweep every 4 seconds:
    stealthPollTimer = setInterval(async () => {
      if (posWatchTimer) return;
      const sc = await apiPost('/api/scan-stealth');
      if (sc.claimed > 0) {
        const note = (sc.memos && sc.memos.length) ? ` — "${sc.memos.join(', ')}"` : '';
        showToast(`✓ Auto-Received +${sc.amount}${note}`);
        await refresh();
      }
    }, 4000);

    window.addEventListener('beforeunload', () => {
      if (posWatchTimer) clearInterval(posWatchTimer);
      if (agentPollTimer) clearInterval(agentPollTimer);
      if (stealthPollTimer) clearInterval(stealthPollTimer);
      if (toastTimer) clearTimeout(toastTimer);
      stopCameraScan();
    });

    const ACTIONS = {
      encryptOrUnlock,
      lockWallet,
      verifyLight,
      scanStealth,
      claimFaucet,
      applyScannedUri,
      startCameraScan,
      stopCameraScan,
      saveContact,
      tapPay,
      createPosQr,
      mintVoucher,
      redeemVoucher,
      revealBackup,
      restoreBackup,
      queueVault,
      addSub,
      runSubs,
      sendBatch,
      splitShamir,
      combineShamir,
      coldSignUi,
      signMultisig,
      lockHtlcSwap,
      openChan,
      tickChan,
      closeChan,
      issueCheck,
      cashCheck,
      cancelCheck,
      issueLimitedKey,
      issueToken,
      runSupplyCheck,
      testJsonRpc,
      lookupOnchainHandle,
      loadOrderBook,
      loadPolls,
      loadDeeds,
      loadPoolsAndPrices,
      previewPayButton,
      loadReceipts,
      makeDepositLink,
      publishReserves,
      saveMicropassSite,
      loadMicropassSites,
      saveAgentPolicy,
      toggleAgentPause,
    };

    document.addEventListener('click', (event) => {
      const target = event.target;
      if (!(target instanceof Element)) return;
      const selectEl = target.closest('[data-select-on-click]');
      if (selectEl && typeof selectEl.select === 'function') {
        selectEl.select();
      }
      const actionEl = target.closest('[data-action]');
      if (!actionEl) return;
      const action = actionEl.getAttribute('data-action');
      if (action && Object.prototype.hasOwnProperty.call(ACTIONS, action)) {
        ACTIONS[action]();
      }
    });

    refresh();
