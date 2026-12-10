let count = 0;
let sendData = null;

const button = document.getElementById('action-btn');
const counter = document.getElementById('counter');
const hostBadge = document.getElementById('host-badge');
const hostLog = document.getElementById('host-log');

function showHostMessage(payload) {
  hostLog.hidden = false;
  hostLog.textContent = JSON.stringify(payload, null, 2);
}

button.addEventListener('click', () => {
  count += 1;
  counter.textContent = String(count);
  if (sendData) {
    try {
      sendData({ type: 'count', count });
    } catch (err) {
      showHostMessage({ error: String(err) });
    }
  }
});

async function connectHostData() {
  try {
    const data = await import('/.well-known/web-tiles/data.js');
    sendData = data.sendData;
    hostBadge.textContent = 'Host connected';
    data.addDataHandler((payload) => {
      showHostMessage(payload);
    });
    data.listen();
  } catch {
    hostBadge.textContent = 'Standalone';
  }
}

connectHostData();
