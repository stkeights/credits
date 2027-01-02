// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Embeddable `"Pay with Credits (∀)"` JavaScript checkout widget (`EMBED_CHECKOUT_JS`) and
//! QR / pay-button helpers.

use xcr_http_kit::{json_escape, percent_decode, query_param};
use xcr_sdk::{QrCode, format_pay_button_json};

/// Zero-dependency embeddable JavaScript checkout widget served at `GET /embed/xcr-checkout.js`.
pub const EMBED_CHECKOUT_JS: &str = r##"(function(){
  const scriptEl = document.currentScript || document.querySelector('script[src*="xcr-checkout.js"]');
  const origin = scriptEl ? new URL(scriptEl.src, window.location.href).origin : window.location.origin;

  function escapeHtml(s) {
    return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  // The order's price comes from the shop's server, signed (a checkout intent), never from
  // the page: a buyer can edit the page, not the signature.
  function intentOf(el) {
    const d = el.dataset;
    if (!d.invoice || !/^[0-9]+$/.test(d.amountBits || '') || !/^[0-9]+$/.test(d.expires || '') || !/^[0-9a-fA-F]{64}$/.test(d.sig || '')) return null;
    return { invoice: d.invoice, bits: d.amountBits, expires: d.expires, sig: d.sig };
  }

  function intentQuery(it) {
    return `invoice=${encodeURIComponent(it.invoice)}&amount_bits=${it.bits}&expires=${it.expires}&sig=${it.sig}`;
  }

  function formatXcr(bits) {
    const b = BigInt(bits);
    const frac = String(b % 1000000000000n).padStart(12, '0').replace(/0+$/, '');
    return (b / 1000000000000n).toString() + (frac ? '.' + frac.padEnd(2, '0') : '.00');
  }

  function mountButton(el) {
    if (el.dataset.xcrMounted) return;
    el.dataset.xcrMounted = '1';
    const it = intentOf(el);
    const memo = el.dataset.memo || 'Order';
    const btn = document.createElement('button');
    btn.style.cssText = 'background:#76b82a;color:#0b1105;border:none;border-radius:9px;padding:10px 18px;font:700 14px system-ui,sans-serif;cursor:pointer;box-shadow:0 2px 10px rgba(118,184,42,0.35);';
    if (!it) {
      btn.textContent = '∀ Checkout unavailable';
      btn.disabled = true;
      console.error('xcr-pay-button needs a signed checkout intent from the shop\'s server: data-invoice, data-amount-bits, data-expires and data-sig.');
      el.appendChild(btn);
      return;
    }
    const amt = formatXcr(it.bits);
    btn.textContent = `∀ Pay ${amt} XCR`;
    btn.onclick = () => openModal(el, it, amt, memo);
    el.appendChild(btn);
  }

  async function openModal(hostEl, it, amt, memo) {
    const inv = it.invoice;
    const info = await fetch(`${origin}/api/invoice-uri?${intentQuery(it)}&memo=${encodeURIComponent(memo)}`).then(r => r.json()).catch(() => ({ error: 'The shop\'s checkout could not be reached.' }));
    if (!info.uri) {
      alert(String(info.error || 'This checkout could not be opened.'));
      return;
    }
    const safeUri = String(info.uri || '');
    const overlay = document.createElement('div');
    overlay.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,0.72);display:flex;align-items:center;justify-content:center;z-index:99999;';
    const box = document.createElement('div');
    box.style.cssText = 'background:#181d22;color:#eef2f6;border:1px solid #2a323b;border-radius:16px;padding:22px;width:320px;text-align:center;font-family:system-ui,sans-serif;';
    box.innerHTML = `
      <div style="font-weight:700;font-size:16px;margin-bottom:4px;">Pay with Credits (\u2200)</div>
      <div style="color:#94a3b8;font-size:12.5px;margin-bottom:12px;">\u2200 ${escapeHtml(amt)} XCR \u00b7 ${escapeHtml(memo)} (${escapeHtml(inv)})</div>
      <div style="background:#fff;border-radius:12px;padding:10px;width:190px;height:190px;margin:0 auto 12px;">
        <img src="${origin}/api/qr.svg?data=${encodeURIComponent(safeUri)}" style="width:100%;height:100%;display:block;" alt="XCR QR"/>
      </div>
      <div id="xcrModalState" style="font-size:12.5px;color:#c8a96e;margin-bottom:12px;">Scan QR or tap URI \u2014 settles in ~170 ms</div>
      <input id="xcrModalUriInput" readonly onclick="this.select()" style="width:100%;background:#0f1215;border:1px solid #2a323b;color:#eef2f6;padding:6px 8px;border-radius:6px;font:11px monospace;margin-bottom:10px;"/>
      <button id="xcrCloseBtn" style="background:transparent;color:#94a3b8;border:1px solid #2a323b;border-radius:7px;padding:6px 14px;cursor:pointer;">Cancel</button>
    `;
    box.querySelector('#xcrModalUriInput').value = safeUri;
    overlay.appendChild(box);
    document.body.appendChild(overlay);

    const timer = setInterval(async () => {
      const st = await fetch(`${origin}/api/checkout-status?inv=${encodeURIComponent(inv)}&${intentQuery(it)}`).then(r => r.json()).catch(() => ({ paid: false }));
      if (st.paid) {
        clearInterval(timer);
        const stateEl = box.querySelector('#xcrModalState');
        if (stateEl) {
          stateEl.innerHTML = `<strong style="color:#76b82a">\u2713 PAID &amp; SETTLED (${escapeHtml(st.amount)})</strong>`;
        }
        hostEl.dispatchEvent(new CustomEvent('xcr:paid', { detail: st, bubbles: true }));
        setTimeout(() => overlay.remove(), 1800);
      }
    }, 1400);

    box.querySelector('#xcrCloseBtn').onclick = () => { clearInterval(timer); overlay.remove(); };
  }

  function initAll() { document.querySelectorAll('.xcr-pay-button').forEach(mountButton); }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', initAll);
  else initAll();
})();
"##;

/// Encodes `data` as an SVG QR code response (`(status, content_type, body)`).
pub fn render_qr_svg(data: &str) -> (&'static str, &'static str, String) {
    match QrCode::encode_str(data) {
        Ok(qr) => ("200 OK", "image/svg+xml; charset=utf-8", qr.to_svg(4)),
        Err(e) => (
            "400 Bad Request",
            "application/json",
            format!(r#"{{"error":"{}"}}"#, json_escape(&e.to_string())),
        ),
    }
}

/// Builds a public `GET /api/pay-button` response while rejecting `?to=` destination overrides.
pub fn public_pay_button_json(
    default_recipient: &str,
    query: &str,
) -> (&'static str, &'static str, String) {
    if query_param(query, "to").is_some() {
        return (
            "403 Forbidden",
            "application/json; charset=utf-8",
            String::from(
                r#"{"accepted":false,"error":"destination override (?to=) is not permitted on public pay-button"}"#,
            ),
        );
    }
    let amount = query_param(query, "amount")
        .map(percent_decode)
        .unwrap_or_else(|| "5.00".to_owned());
    let label = query_param(query, "label")
        .map(percent_decode)
        .unwrap_or_else(|| "Payment".to_owned());
    (
        "200 OK",
        "application/json; charset=utf-8",
        format_pay_button_json(default_recipient, &amount, &label),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embed_checkout_js_escapes_untrusted_dom_strings() {
        assert!(EMBED_CHECKOUT_JS.contains("function escapeHtml("));
        assert!(!EMBED_CHECKOUT_JS.contains("${memo}"));
        assert!(!EMBED_CHECKOUT_JS.contains("${st.amount}"));
        assert!(!EMBED_CHECKOUT_JS.contains("value=\"${info.uri}\""));
        assert!(!EMBED_CHECKOUT_JS.contains("dataset.amount ||"));
        assert!(EMBED_CHECKOUT_JS.contains("amount_bits="));
        assert!(EMBED_CHECKOUT_JS.contains("&sig="));
    }
}
