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

'use strict';

function escapeHtml(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function formatUintDecimal(strVal, fallbackNum) {
  const raw = typeof strVal === 'string' && /^\d+$/.test(strVal)
    ? strVal
    : String(fallbackNum ?? 0);
  return raw.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

function fmtCountdown(sec, genesisUtc) {
  const n = Number(sec || 0);
  const utc = genesisUtc || 'live';
  if (n <= 0) return `Mainnet Genesis Active (${utc})`;
  const d = Math.floor(n / 86400);
  const h = Math.floor((n % 86400) / 3600);
  const m = Math.floor((n % 3600) / 60);
  return `Mainnet Genesis Standby: ${d}d ${h}h ${m}m (${utc})`;
}

function runNodeCommandFor(net) {
  if (net === 'xcr-mainnet-2027') return 'xcr-console peer --mainnet --bind 0.0.0.0:9500 --data-dir ./my-mainnet-node';
  if (net === 'xcr-devnet-local') return 'xcr-console daemon --bind 127.0.0.1:9500 --data-dir ./my-devnet-node';
  return 'xcr-console peer --testnet --bind 0.0.0.0:9501 --data-dir ./my-testnet-node';
}

async function runInspect() {
  const input = document.getElementById('qInput');
  const q = input ? input.value.trim() : '';
  if (!q) return;
  const box = document.getElementById('inspectBox');
  if (!box) return;
  box.classList.remove('hidden');
  box.innerHTML = '<span class="muted">Verifying cryptographic Merkle proof against the ledger…</span>';
  const r = await fetch(`/api/inspect?q=${encodeURIComponent(q)}`).then(x => x.json());
  if (!r.found) {
    box.innerHTML = `<span class="bad">Not Found:</span> <span class="muted">${escapeHtml(r.error)}</span>`;
  } else if (r.type === 'account') {
    const ok = r.merkle_verified === true;
    const banner = ok
      ? '<div class="ok banner-mb">✓ Account Verified in Canonical Ledger State Root</div>'
      : '<div class="bad banner-mb">✗ Merkle Proof Verification Failed (Root Mismatch or Invalid Proof)</div>';
    box.innerHTML = `
      ${banner}
      <div>Pocket Address: <strong class="mono">${escapeHtml(r.target)}</strong> · Balance: <strong>${escapeHtml(r.balance)}</strong> · Nonce: <strong>${escapeHtml(r.nonce_str ?? r.nonce)}</strong></div>
      <div class="mono detail-mt">Merkle Inclusion Verified: ${escapeHtml(r.merkle_verified)} (${escapeHtml(r.proof_bytes)} bytes · Root ${escapeHtml(r.authenticated_root)})</div>
    `;
  } else {
    const ok = r.root_verified === true;
    const banner = ok
      ? '<div class="ok banner-mb">✓ Finalized Transaction Confirmed</div>'
      : '<div class="bad banner-mb">✗ Unverified Transaction Reply (Canonical State Root Not Verified)</div>';
    box.innerHTML = `
      ${banner}
      <div class="mono">Tx ID: <strong>${escapeHtml(r.target)}</strong></div>
      <div class="mono detail-mt">Epoch ${escapeHtml(r.epoch)} · Root Verified: ${escapeHtml(r.root_verified)} · State Root: ${escapeHtml(r.state_root)}</div>
    `;
  }
}

async function refresh() {
  try {
    const r = await fetch('/api/explorer', { cache: 'no-store' });
    const d = await r.json();
    document.getElementById('m-epoch').textContent = d.network_online ? d.epoch : '—';
    document.getElementById('m-supply').textContent = d.network_online ? d.circulating_supply : '—';
    document.getElementById('m-burned').textContent = d.network_online ? d.total_burned : '—';
    document.getElementById('m-txs').textContent = d.network_online ? formatUintDecimal(d.finalized_tx_count_str, d.finalized_tx_count) : '—';
    document.getElementById('m-root').textContent = d.canonical_state_root || '—';
    document.getElementById('m-genesis').textContent = fmtCountdown(d.seconds_to_mainnet_genesis, d.mainnet_genesis_utc);
    document.getElementById('run-node-cmd').textContent = runNodeCommandFor(d.network);

    const pill = document.getElementById('health-pill');
    const htxt = document.getElementById('health-text');
    pill.classList.remove('pill-healthy', 'pill-syncing', 'pill-offline');
    if (d.network_online && d.consensus_synced) {
      pill.classList.add('pill-healthy');
      htxt.textContent = 'Network Healthy · Confirming Payments';
    } else if (d.network_online) {
      pill.classList.add('pill-syncing');
      htxt.textContent = 'Network Online · Syncing Epoch';
    } else {
      pill.classList.add('pill-offline');
      htxt.textContent = 'Network Offline';
    }
  } catch (_) {}
}

const inspectBtn = document.getElementById('inspectBtn');
if (inspectBtn) {
  inspectBtn.addEventListener('click', () => { runInspect(); });
}
const qInput = document.getElementById('qInput');
if (qInput) {
  qInput.addEventListener('keydown', (event) => {
    if (event.key === 'Enter') runInspect();
  });
}

refresh();
setInterval(refresh, 3000);
