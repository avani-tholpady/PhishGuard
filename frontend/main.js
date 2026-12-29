// ─── Canvas Particle Background ───
const canvas = document.getElementById('bg-canvas');
const ctx = canvas.getContext('2d');
let W, H, particles = [];
function resize() { W = canvas.width = window.innerWidth; H = canvas.height = window.innerHeight; }
class Particle {
  constructor() { this.reset(); }
  reset() { this.x=Math.random()*W; this.y=Math.random()*H; this.r=Math.random()*1.5+0.3; this.vx=(Math.random()-0.5)*0.4; this.vy=(Math.random()-0.5)*0.4; this.alpha=Math.random()*0.6+0.1; this.color=Math.random()>0.5?'99,102,241':'34,211,238'; }
  update() { this.x+=this.vx; this.y+=this.vy; if(this.x<0||this.x>W||this.y<0||this.y>H) this.reset(); }
  draw() { ctx.beginPath(); ctx.arc(this.x,this.y,this.r,0,Math.PI*2); ctx.fillStyle=`rgba(${this.color},${this.alpha})`; ctx.fill(); }
}
function initParticles() { particles=[]; const n=Math.floor((W*H)/8000); for(let i=0;i<n;i++) particles.push(new Particle()); }
function drawConnections() { for(let i=0;i<particles.length;i++) for(let j=i+1;j<particles.length;j++) { const dx=particles[i].x-particles[j].x, dy=particles[i].y-particles[j].y, d=Math.sqrt(dx*dx+dy*dy); if(d<110){ctx.beginPath();ctx.moveTo(particles[i].x,particles[i].y);ctx.lineTo(particles[j].x,particles[j].y);ctx.strokeStyle=`rgba(99,102,241,${0.15*(1-d/110)})`;ctx.lineWidth=0.6;ctx.stroke();} } }
function animate() { ctx.clearRect(0,0,W,H); particles.forEach(p=>{p.update();p.draw();}); drawConnections(); requestAnimationFrame(animate); }
window.addEventListener('resize',()=>{resize();initParticles();}); resize(); initParticles(); animate();

// ─── Tab switching (URL / QR) ───
function switchScanTab(tab) {
  document.querySelectorAll('.scan-tab').forEach(t => t.classList.remove('active'));
  document.querySelector(`.scan-tab[data-tab="${tab}"]`).classList.add('active');
  document.querySelector('.url-section').classList.toggle('active', tab==='url');
  document.querySelector('.qr-section').classList.toggle('active', tab==='qr');
}

// ─── QR Code Scanner ───
const qrDrop = document.getElementById('qrDrop');
const qrFile = document.getElementById('qrFile');
if(qrDrop) {
  qrDrop.addEventListener('click', () => qrFile.click());
  qrDrop.addEventListener('dragover', e => { e.preventDefault(); qrDrop.style.borderColor='var(--neon)'; });
  qrDrop.addEventListener('dragleave', () => { qrDrop.style.borderColor=''; });
  qrDrop.addEventListener('drop', e => { e.preventDefault(); qrDrop.style.borderColor=''; if(e.dataTransfer.files[0]) handleQR(e.dataTransfer.files[0]); });
  qrFile.addEventListener('change', () => { if(qrFile.files[0]) handleQR(qrFile.files[0]); });
}

function handleQR(file) {
  const reader = new FileReader();
  reader.onload = function(e) {
    const img = new Image();
    img.onload = function() {
      const c = document.createElement('canvas');
      c.width = img.width; c.height = img.height;
      const cx = c.getContext('2d');
      cx.drawImage(img, 0, 0);
      const imageData = cx.getImageData(0, 0, c.width, c.height);
      const code = jsQR(imageData.data, c.width, c.height);
      if (code && code.data) {
        document.getElementById('urlInput').value = code.data;
        switchScanTab('url');
        qrDrop.textContent = '✅ QR decoded: ' + code.data.substring(0, 50) + (code.data.length > 50 ? '...' : '');
        checkURL();
      } else {
        qrDrop.innerHTML = '❌ No QR code found. Try another image.';
        setTimeout(() => { qrDrop.innerHTML = '📷 Drop QR code image here or click to upload'; }, 3000);
      }
    };
    img.src = e.target.result;
  };
  reader.readAsDataURL(file);
}

// ─── Scanner Logic ───
let lastScanData = null;

async function checkURL() {
  const url = document.getElementById('urlInput').value.trim();
  if (!url) { shake(document.getElementById('urlInput')); return; }

  const scanBtn = document.getElementById('scanBtn');
  const resultEl = document.getElementById('result');
  scanBtn.disabled = true;
  scanBtn.querySelector('#btnText').textContent = 'Scanning...';

  resultEl.style.display = 'block';
  resultEl.className = 'scanning';
  resultEl.innerHTML = '<div class="scanner-anim"><div class="scan-ring"></div><div><div class="result-title" style="color:#a5b4fc">Analyzing URL...</div><div class="result-sub">Running threat detection</div></div></div>';

  try {
    const res = await fetch('/predict', {
      method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({url})
    });
    const data = await res.json();
    if (!res.ok || data.error) {
      resultEl.className = 'warn';
      resultEl.innerHTML = `<div class="result-inner"><div class="result-header"><div class="result-icon">⚠️</div><div><div class="result-title">Scan Error</div><div class="result-sub">${escapeHtml(data.error || 'Unable to scan this URL.')}</div></div></div></div>`;
      return;
    }
    lastScanData = { url, ...data, timestamp: new Date().toISOString() };
    renderResult(data, url);
  } catch(e) {
    resultEl.className = 'warn';
    resultEl.innerHTML = '<div class="result-inner"><div class="result-header"><div class="result-icon">⚠️</div><div><div class="result-title">Server Unreachable</div><div class="result-sub">Unable to reach the scanning service right now. Please wait a moment and try again.</div></div></div></div>';
  } finally {
    scanBtn.disabled = false;
    scanBtn.querySelector('#btnText').textContent = 'Scan URL Now';
  }
}

function renderResult(data, url) {
  const el = document.getElementById('result');
  if (data.result === 'Phishing') {
    el.className = 'danger';
    let html = `<div class="result-inner">
      <div class="result-header"><div class="result-icon">🚨</div><div><div class="result-title">PHISHING DETECTED</div><div class="result-sub">This URL shows signs of a phishing attack.</div></div></div>
      <div class="confidence-bar"><div class="confidence-fill" style="width:${Number(data.confidence)||0}%;background:#ef4444"></div></div>
      <div class="confidence-label">Confidence: ${Number(data.confidence)||0}%</div>`;
    if (data.reasons && data.reasons.length) {
      html += '<ul class="reasons-list">';
      data.reasons.forEach(r => html += `<li>${escapeHtml(r)}</li>`);
      html += '</ul>';
    }
    if (data.safe_url && /^https?:\/\//i.test(data.safe_url)) {
      const safe = escapeHtml(data.safe_url);
      html += `<div class="safe-url-box">🔒 Safe alternative: <a href="${safe}" target="_blank" rel="noopener noreferrer">${safe}</a></div>`;
    }
    html += feedbackHTML();
    html += '<button class="pdf-btn" onclick="downloadPDF()">📄 Download PDF Report</button>';
    html += '</div>';
    el.innerHTML = html;
    attachFeedbackHandlers(url, 'Phishing');
  } else if (data.result === 'Legitimate') {
    el.className = 'safe';
    const sub = data.message ? escapeHtml(data.message) : 'No obvious phishing indicators found.';
    let html = `<div class="result-inner">
      <div class="result-header"><div class="result-icon">✅</div><div><div class="result-title">Appears Legitimate</div><div class="result-sub">${sub}</div></div></div>
      <div class="confidence-bar"><div class="confidence-fill" style="width:${Number(data.confidence)||0}%;background:#10b981"></div></div>
      <div class="confidence-label">Confidence: ${Number(data.confidence)||0}%</div>`;
    html += feedbackHTML();
    html += '<button class="pdf-btn" onclick="downloadPDF()">📄 Download PDF Report</button>';
    html += '</div>';
    el.innerHTML = html;
    attachFeedbackHandlers(url, 'Legitimate');
  } else {
    el.className = 'warn';
    el.innerHTML = `<div class="result-inner"><div class="result-header"><div class="result-icon">⚠️</div><div><div class="result-title">Unexpected</div><div class="result-sub">${escapeHtml(JSON.stringify(data))}</div></div></div></div>`;
  }
}

function feedbackHTML() {
  return `<div class="feedback-row" id="feedbackRow">Was this correct?
    <button class="fb-btn" data-correct="true">👍 Yes</button>
    <button class="fb-btn" data-correct="false">👎 No</button></div>`;
}

function attachFeedbackHandlers(url, result) {
  const row = document.getElementById('feedbackRow');
  if (!row) return;
  row.querySelectorAll('.fb-btn').forEach(btn => {
    btn.addEventListener('click', () => sendFeedback(url, result, btn.dataset.correct === 'true', btn));
  });
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

async function sendFeedback(url, result, correct, btn) {
  try {
    await fetch('/feedback', {
      method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({url, result, correct})
    });
    document.getElementById('feedbackRow').innerHTML = '✅ Thanks for your feedback!';
  } catch(e) {
    document.getElementById('feedbackRow').innerHTML = '⚠️ Could not send feedback.';
  }
}

// ─── PDF Report ───
function downloadPDF() {
  if (!lastScanData) return;
  if (!window.jspdf || !window.jspdf.jsPDF) {
    alert('PDF library failed to load. Check your internet connection and reload the page.');
    return;
  }
  const { jsPDF } = window.jspdf;
  const doc = new jsPDF();
  const d = lastScanData;

  doc.setFillColor(3, 7, 18);
  doc.rect(0, 0, 210, 297, 'F');
  doc.setTextColor(241, 245, 249);

  doc.setFontSize(22); doc.setFont(undefined, 'bold');
  doc.text('PhishGuard Scan Report', 20, 25);
  doc.setDrawColor(99, 102, 241); doc.setLineWidth(0.5);
  doc.line(20, 30, 190, 30);

  doc.setFontSize(11); doc.setFont(undefined, 'normal');
  doc.text('Generated: ' + new Date().toLocaleString(), 20, 40);
  doc.text('URL Scanned:', 20, 52);
  doc.setFont(undefined, 'bold');
  doc.setTextColor(34, 211, 238);
  doc.text(d.url.substring(0, 80), 20, 60);

  doc.setTextColor(241, 245, 249);
  doc.setFontSize(16); doc.setFont(undefined, 'bold');
  const color = d.result === 'Phishing' ? [239,68,68] : [16,185,129];
  doc.setTextColor(...color);
  doc.text('Result: ' + d.result, 20, 78);

  doc.setTextColor(241, 245, 249);
  doc.setFontSize(11); doc.setFont(undefined, 'normal');
  doc.text('Confidence: ' + (d.confidence || 'N/A') + '%', 20, 88);

  let y = 100;
  if (d.reasons && d.reasons.length) {
    doc.setFont(undefined, 'bold');
    doc.text('Detection Reasons:', 20, y); y += 10;
    doc.setFont(undefined, 'normal');
    d.reasons.forEach(r => { doc.text('  - ' + r, 20, y); y += 8; });
  }
  if (d.safe_url) {
    y += 5;
    doc.setFont(undefined, 'bold');
    doc.text('Safe Alternative:', 20, y); y += 8;
    doc.setTextColor(16, 185, 129);
    doc.text(d.safe_url, 20, y);
  }

  doc.save('PhishGuard_Report.pdf');
}

// ─── Helpers ───
function shake(el) { el.style.animation='none'; el.offsetHeight; el.style.animation='shake 0.4s ease'; el.addEventListener('animationend',()=>el.style.animation='',{once:true}); }
document.getElementById('urlInput').addEventListener('keydown', e => { if(e.key==='Enter') checkURL(); });
