// V-13: memo content comes from users. textContent makes it a text node, so
// the browser never parses it as HTML. Do not use innerHTML here.
function memoElement(memo) {
  const box = document.createElement('div');
  box.className = 'memo';
  const merchant = document.createElement('strong');
  merchant.textContent = memo.merchant_id;
  const content = document.createElement('p');
  content.textContent = memo.content;
  box.append(merchant, content);
  return box;
}

async function load() {
  const memos = document.getElementById('memos');
  const res = await fetch('/api/v1/admin/merchants/acme/memos', {
    headers: { Authorization: 'Bearer ' + document.getElementById('token').value },
  });
  if (!res.ok) { memos.textContent = 'Failed to load.'; return; }
  const data = await res.json();
  memos.replaceChildren(...data.memos.map(memoElement));
}

document.getElementById('load').addEventListener('click', load);
